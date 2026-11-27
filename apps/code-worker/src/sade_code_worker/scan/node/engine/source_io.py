"""Reading files of the scanned project: a file the scanner may not read is skipped and reported, never a failed scan."""


def unreadable(rel, exc):
    return {'code': 'FILE_UNREADABLE', 'file': rel, 'error': type(exc).__name__,
            'message': 'File could not be read (permission or I/O error) and was skipped; APIs or types inside it are missing.'}


def read_bytes(path, rel, diagnostics):
    """File bytes, or None after recording FILE_UNREADABLE (once per file) in `diagnostics`."""
    try:
        return path.read_bytes()
    except OSError as exc:
        if not any(d.get('code') == 'FILE_UNREADABLE' and d.get('file') == rel for d in diagnostics):
            diagnostics.append(unreadable(rel, exc))
        return None


def as_text(data):
    """Same text as Path.read_text(encoding='utf-8', errors='replace'): undecodable bytes replaced, newlines universal."""
    return data.decode('utf-8', 'replace').replace('\r\n', '\n').replace('\r', '\n')


UTF16_BOMS = ((b'\xff\xfe', 'utf-16-le'), (b'\xfe\xff', 'utf-16-be'))
FALLBACK_ENCODINGS = ('cp949',)        # legacy Korean sources; tried only when the bytes are not valid UTF-8


def utf16_without_bom(data):
    """'utf-16-le' / 'utf-16-be' for BOM-less UTF-16 source (many NUL bytes on one side), else None. Source text never
    contains NUL, so this does not misfire on UTF-8 or legacy single/double-byte encodings."""
    if len(data) < 8 or len(data) % 2: return None
    sample = data[:4000]
    odd, even = sample[1::2].count(0), sample[0::2].count(0)
    half = len(sample) // 2
    if odd > half * 0.3 and even < half * 0.05: return 'utf-16-le'
    if even > half * 0.3 and odd < half * 0.05: return 'utf-16-be'
    return None


def to_utf8(data, rel, diagnostics, declared=None, forced=None):
    """Source bytes re-encoded as UTF-8 for parsing; line structure is unchanged, so evidence lines stay valid.

    Order: UTF-16 (BOM, or BOM-less detected by NUL bytes) > valid UTF-8 > --source-encoding (`forced`) > encoding
    declared by the project (`declared`, e.g. pom sourceEncoding or a Python coding cookie) > CP949. Valid UTF-8 is
    never re-decoded (Korean legacy bytes are practically never valid UTF-8), and --source-encoding beats a wrong
    declaration such as latin-1, which would decode anything. A conversion is
    reported once per file as SOURCE_ENCODING_CONVERTED; bytes no candidate decodes stay UTF-8 with replacement
    characters (SOURCE_ENCODING_UNKNOWN). Hash the original bytes (input_manifest) before calling this.
    """
    def note(code, encoding, message):
        diagnostics.append({'code': code, 'file': rel, 'encoding': encoding, 'message': message})

    for bom, name in UTF16_BOMS:
        if data.startswith(bom):
            note('SOURCE_ENCODING_CONVERTED', name, 'UTF-16 source converted to UTF-8 for analysis.')
            return data.decode(name, 'replace').lstrip('\ufeff').encode('utf-8')
    bomless = utf16_without_bom(data)
    if bomless:
        try:
            text = data.decode(bomless)
            note('SOURCE_ENCODING_CONVERTED', bomless, 'UTF-16 source without BOM converted to UTF-8 for analysis.')
            return text.encode('utf-8')
        except UnicodeDecodeError:
            pass
    candidates = [e for e in ('utf-8', forced, declared) if e] + list(FALLBACK_ENCODINGS)
    for encoding in dict.fromkeys(candidates):
        try:
            text = data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
        if encoding.replace('_', '-').lower() in ('utf-8', 'utf8'):
            return data
        note('SOURCE_ENCODING_CONVERTED', encoding, 'Source decoded as ' + encoding + ' and converted to UTF-8 for analysis.')
        return text.encode('utf-8')
    note('SOURCE_ENCODING_UNKNOWN', None, 'Source is not valid in ' + ', '.join(dict.fromkeys(candidates)) +
         '; undecodable bytes were replaced, so names or paths in this file may be wrong. Use --source-encoding.')
    return data.decode('utf-8', 'replace').encode('utf-8')
