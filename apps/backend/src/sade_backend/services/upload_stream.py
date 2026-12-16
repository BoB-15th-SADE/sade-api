"""Bounded file uploads. Validate the entire file before sending any part of it.

A late CP949 byte can change the decoding of earlier rows. Stage only encrypted chunks,
with a disposable key per request, and replay the validated stream into Vector.
"""
import codecs
import csv
import hashlib
import io
import json
import os
import sqlite3
import struct
import tempfile
import time
import zlib
from collections.abc import Iterator
from contextlib import ExitStack, closing
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sade_backend.services import line_upload, log_mapping, vector_client

BLOCK = 256 * 1024
MAX_RECORD = 1024 * 1024
MAX_UPLOAD_ROWS = 2**31 - 1  # PostgreSQL integer counters in ops.log_csv_upload.
IN_MEMORY_KEYS = 128 * 1024
PARTITION_KEYS = 1024 * 1024


class _Distinct:
    """Count 128-bit keyed digests without a random disk lookup for every row.

    Once the small in-memory set is full, append to files by first digest byte.
    Each digest belongs to exactly one file, so partition counts can be summed.
    The files are deleted together on completion, cancellation or error.
    """

    def __init__(self, stack: ExitStack):
        self.key = os.urandom(32)
        self.stack = stack
        self.small: set[bytes] = set()
        self.buckets = {}

    def _append(self, digest: bytes) -> None:
        number = digest[0]
        f = self.buckets.get(number)
        if f is None:
            f = self.stack.enter_context(tempfile.TemporaryFile(buffering=32 * 1024))
            self.buckets[number] = f
        f.write(digest)

    def add(self, data: bytes) -> None:
        digest = hashlib.blake2b(data, key=self.key, digest_size=16).digest()
        if self.buckets:
            self._append(digest)
            return
        self.small.add(digest)
        if len(self.small) > IN_MEMORY_KEYS:
            for existing in self.small:
                self._append(existing)
            self.small.clear()

    @staticmethod
    def _keys(f) -> Iterator[bytes]:
        f.seek(0)
        while chunk := f.read(BLOCK):
            for (digest,) in struct.iter_unpack("16s", chunk):
                yield digest

    def _count_partition(self, f) -> int:
        seen = set()
        for digest in self._keys(f):
            seen.add(digest)
            if len(seen) > PARTITION_KEYS:
                # Even a highly skewed or unusually large partition stays bounded.
                seen.clear()
                with closing(sqlite3.connect("")) as db:
                    db.execute("PRAGMA cache_size=-4096")
                    db.execute("CREATE TABLE seen (digest BLOB PRIMARY KEY) WITHOUT ROWID")
                    db.executemany("INSERT OR IGNORE INTO seen VALUES (?)", ((k,) for k in self._keys(f)))
                    return db.total_changes
        return len(seen)

    def count(self) -> int:
        return len(self.small) + sum(self._count_partition(f) for f in self.buckets.values())


@dataclass
class Counts:
    rows: int = 0
    distinct: int = 0
    older: int = 0
    empty: int = 0
    unparsed: int = 0
    not_request: int = 0
    console: int = 0


class Upload:
    """Each request owns one auto-removed file. Only the request knows the decryption key."""

    def __init__(self):
        self.cipher = AESGCM(AESGCM.generate_key(bit_length=256))
        self.blocks = 0
        self.encoding = ""
        self.columns: list[str] = []
        self.delimiter = ""
        self.counts = Counts()
        self.file = tempfile.TemporaryFile()
        self.decoder = codecs.getincrementaldecoder(vector_client.ENCODINGS[0])()
        self.partial = ""
        self.physical_lines = 0
        self.nonempty = False

    @staticmethod
    def _split_lines(text: str, *, csv_file: bool = False) -> tuple[list[str], str]:
        if csv_file:
            # CSV records end only at CR, LF or CRLF. str.splitlines() also breaks
            # on characters such as U+2028, which can occur inside unquoted values.
            with io.StringIO(text, newline="") as block:
                parts = block.readlines()
        else:
            parts = text.splitlines(keepends=True)
        # The last line may end in the first half of a CRLF pair.
        partial = parts.pop() if parts else ""
        # Only the first part can have a previous block prepended.
        if len(partial) > MAX_RECORD or (parts and len(parts[0]) > MAX_RECORD):
            raise ValueError(f"A log line exceeds the maximum length of {MAX_RECORD:,} characters.")
        return parts, partial

    def _check_utf8(self, data: bytes, final: bool = False) -> None:
        # Validate during the upload so UTF-8 logs need only one disk replay.
        if self.decoder is None:
            return
        try:
            text = self.decoder.decode(data, final)
            parts, self.partial = self._split_lines(self.partial + text)
        except ValueError:
            # Replay for a complete CP949 fallback or a precise length error.
            self.decoder = None
            self.partial = ""
            return
        if final and self.partial:
            parts.append(self.partial)
        self.physical_lines += len(parts)
        if not self.nonempty:
            self.nonempty = any(line_upload.ANSI.sub("", line).strip() for line in parts)

    def write(self, chunk: bytes) -> None:
        for i in range(0, len(chunk), BLOCK):
            data = chunk[i:i + BLOCK]
            self._check_utf8(data)
            compressed = zlib.compress(data, level=1)
            # Authenticate the storage format tag along with the bytes.
            payload = b"Z" + compressed if len(compressed) < len(data) else b"R" + data
            sealed = self.cipher.encrypt(self.blocks.to_bytes(12), payload, None)
            self.file.write(len(sealed).to_bytes(4))
            self.file.write(sealed)
            self.blocks += 1

    def _blocks(self) -> Iterator[bytes]:
        self.file.seek(0)
        for i in range(self.blocks):
            size = int.from_bytes(self.file.read(4))
            if not 17 < size <= BLOCK + 17:
                raise OSError("Invalid temporary upload block.")
            payload = self.cipher.decrypt(i.to_bytes(12), self.file.read(size), None)
            yield zlib.decompress(payload[1:]) if payload[:1] == b"Z" else payload[1:]

    def _lines(self, *, csv_file: bool = False) -> Iterator[str]:
        partial = ""
        for chunk in codecs.iterdecode(self._blocks(), self.encoding):
            parts, partial = self._split_lines(partial + chunk, csv_file=csv_file)
            yield from parts
        if partial:
            yield partial

    def _records(self) -> Iterator[list[str]]:
        # csv.reader consumes multiple physical lines for a quoted field.
        length = 0

        def bounded():
            nonlocal length
            for line in self._lines(csv_file=True):
                length += len(line)
                if length > MAX_RECORD:
                    raise ValueError(f"A CSV record exceeds the maximum length of {MAX_RECORD:,} characters.")
                yield line

        for record in csv.reader(bounded(), delimiter=self.delimiter, strict=True):
            length = 0
            yield record

    def prepare(self, csv_file: bool) -> None:
        self._check_utf8(b"", final=True)
        nonempty = self.nonempty
        physical_lines = self.physical_lines
        for index, encoding in enumerate(vector_client.ENCODINGS):
            self.encoding = encoding
            if index == 0 and self.decoder is not None:
                break
            try:
                # Check decoding and physical line limits through EOF, including the final byte.
                nonempty = False
                physical_lines = 0
                for line in self._lines(csv_file=csv_file):
                    physical_lines += 1
                    if not nonempty and line_upload.ANSI.sub("", line).strip():
                        nonempty = True
                break
            except UnicodeDecodeError:
                continue
        else:
            raise ValueError("The file is neither UTF-8 nor CP949 (EUC-KR) text. Save it as UTF-8 and upload again.")
        if csv_file:
            self.delimiter = vector_client.delimiter(next(self._lines(csv_file=True), ""))
            records = self._records()
            try:
                self.columns = [name.strip() for name in next(records, [])]
                if not any(self.columns):
                    raise ValueError("The first line must be a header with column names.")
                if len(self.columns) > 4096:
                    raise ValueError("A CSV file may have at most 4096 columns.")
                for values in records:
                    if any(v.strip() for v in values):
                        self.counts.rows += 1
                        if self.counts.rows > MAX_UPLOAD_ROWS:
                            raise ValueError(f"Split the CSV into files with at most {MAX_UPLOAD_ROWS:,} non-empty data rows each.")
            except csv.Error as exc:
                raise ValueError("Invalid CSV record. Check quotes and field lengths.") from exc
            if not self.counts.rows:
                raise ValueError("The file has a header but no rows.")
        elif not nonempty:
            raise ValueError("The file has no lines.")
        elif physical_lines > MAX_UPLOAD_ROWS:
            # Blank and ANSI-only lines do not count. Only replay when the physical
            # line count could overflow the upload history counter.
            rows = sum(1 for line in self._lines() if line_upload.ANSI.sub("", line).strip())
            if rows > MAX_UPLOAD_ROWS:
                raise ValueError(f"Split the log into files with at most {MAX_UPLOAD_ROWS:,} non-empty lines each.")

    def csv_rows(self, mapping: dict, days: int) -> Iterator[dict]:
        records = self._records()
        next(records)  # header
        cutoff = log_mapping._cutoff(days, time.time())
        columns = log_mapping._mapped_columns(mapping) if mapping else None
        for values in records:
            if not any(v.strip() for v in values):
                continue
            row = {name: value for name, value in zip(self.columns, values) if name}
            if log_mapping._is_older(mapping.get("@timestamp"), row, cutoff):
                self.counts.older += 1
            elif log_mapping._is_empty(columns, row):
                self.counts.empty += 1
            else:
                self.index.add(json.dumps(row, ensure_ascii=False, sort_keys=True).encode())
            # Vector hashes all columns into sade.line and finds traceparent even
            # when the saved mapping does not explicitly reference that column.
            yield row

    def lines(self, mapping: dict, days: int) -> Iterator[str]:
        group = []
        size = 0
        for raw in self._lines():
            line = line_upload.ANSI.sub("", raw).strip()
            if not line:
                continue
            converted = None if line.startswith("{") else line_upload.console_json(line)
            if converted is not None:
                self.counts.console += 1
                line = converted
            group.append(line)
            size += len(line)
            if len(group) >= line_upload.BATCH_LINES or size >= BLOCK:
                yield from self._split(group, mapping, days)
                group = []
                size = 0
        if group:
            yield from self._split(group, mapping, days)

    def _split(self, group: list[str], mapping: dict, days: int) -> Iterator[str]:
        split = line_upload.split(group, mapping, days)
        self.counts.rows += len(group)
        self.counts.older += split.older
        self.counts.unparsed += split.unparsed
        self.counts.not_request += split.not_request
        for line in split.send:
            self.index.add(line.encode())
            yield line

    def send(self, url: str, mapping: dict, days: int, profile: str = "", body_columns=None, access=None) -> None:
        with ExitStack() as stack:
            self.index = _Distinct(stack)
            if self.columns:
                # Even an empty BodyColumns list carries rules and URL mapping metadata.
                columns = body_columns if body_columns is not None else []
                vector_client.send(url, self.csv_rows(mapping, days), profile, columns, access)
            else:
                line_upload.send(url, self.lines(mapping, days))
            self.counts.distinct = self.index.count()
