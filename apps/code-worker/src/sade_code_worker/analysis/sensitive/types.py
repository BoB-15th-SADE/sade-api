"""SADE profile names/aliases; no runtime validators.

The 19 built-in types come from sade_common.sensitive (builtin.json), the one original that backend CSV detection and
the stream VRL also read. The legacy types below stay code-worker only.
"""
import re

from sade_common import sensitive

# (id, code, category, sensitivity, field names): the shape this package has always used
TYPE_DEFS = [(t['id'], t['label'], t['category'], t['sensitivity'], ' '.join(t['fields']))
             for t in sensitive.builtin()['types']]

LEGACY_DEFS = [
    ('national_id', 'NATIONAL_ID', 'personal', 'critical', 'national_id national_id_number ssn tax_id'),
    ('health', 'HEALTH', 'sensitive', 'critical', 'diagnosis medical_history health_condition disease diagnosis_code patient_condition'),
    ('biometric', 'BIOMETRIC', 'sensitive', 'critical', 'fingerprint biometric_template face_template iris_template'),
    ('credential', 'CREDENTIAL', 'credential', 'critical', 'password passwd access_token refresh_token authorization api_key apikey x_api_key secret client_secret token'),
]

# OpenAPI `format` hints (code_only.formats in builtin.json): email, password, birth-date
FORMAT_TYPES = {fmt: t['id'] for t in sensitive.builtin()['types'] for fmt in t.get('code_only', {}).get('formats', [])}

EMAIL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+")

ALL_TYPES = {r[0]: dict(id=r[0], code=r[1], label=r[1], category=r[2], sensitivity=r[3], aliases=r[4].split()) for r in TYPE_DEFS + LEGACY_DEFS}
TYPES = {r[0]: ALL_TYPES[r[0]] for r in TYPE_DEFS}
