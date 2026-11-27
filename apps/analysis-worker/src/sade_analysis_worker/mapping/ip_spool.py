"""Run-local address rows: spool during build, read once inside result publication."""

import json
from tempfile import TemporaryFile

from .model import OriginAddress


class OriginAddressSpool:
    def __init__(self):
        self.file = None
        self.read = False

    def __enter__(self):
        self.file = TemporaryFile(mode="w+t", encoding="utf-8")
        return self

    def __exit__(self, *exc):
        self.file.close()

    def __call__(self, row: OriginAddress):
        if self.read:
            raise RuntimeError("Address spool already consumed")
        self.file.write(json.dumps(row, ensure_ascii=False) + "\n")

    def __iter__(self):
        if self.read:
            raise RuntimeError("Address spool must only be published once")
        self.read = True
        self.file.seek(0)
        for line in self.file:
            yield OriginAddress(*json.loads(line))
