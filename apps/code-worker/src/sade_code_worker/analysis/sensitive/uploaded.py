"""Classify customer OpenAPI declarations with the existing rules and field keys."""
from collections import Counter, defaultdict
from datetime import datetime

from openapi_spec_validator import validate as validate_openapi

from sade_common.fields import field_key, flatten_fields, openapi_operations
from sade_common.tables.code_sensitive import digest, utc_time
from .extraction import extract_uploaded_spec
from .pipeline import ENGINE_VERSION
from .rules import classify, validate_config, safe_key
from .validation import reference, refs, schema_extensions, validate_uploaded_spec


def analyze_uploaded_spec(inputs, rules, analysis_at, *, on_progress=None):
    document, service = inputs['document'], inputs['service']
    instant, cfg = utc_time(analysis_at), validate_config(rules)
    # Reject remote resolution before invoking a validator that could fetch it.
    for ref in refs(document):
        reference(document, ref)
    if inputs['original_bytes'] is not None:
        validate_uploaded_spec(document, inputs['logical_id'], inputs['original_bytes'])
    else:
        # Legacy JSON POST /specs predates the original-bytes/converted contract.
        if 'x-sade' in document:
            raise ValueError('Legacy upload cannot claim SADE source metadata')
        validate_openapi(document)
        schema_extensions(document)
    if on_progress:
        on_progress()
    extraction = extract_uploaded_spec(document, service, on_progress=on_progress)
    report = {'engine_version': ENGINE_VERSION, 'rules_version': digest(cfg),
        'input_sha256': digest(document), 'analysis_at': instant, 'status': 'completed',
        'source': 'spec', 'service': service, 'fields': [], 'issues': extraction.issues,
        'api_coverage': extraction.coverage}
    for index, declaration in enumerate(extraction.fields):
        result = classify(declaration, cfg, datetime.fromisoformat(instant).date())
        report['fields'].append(result)
        if result['state'] == 'unresolved' and not declaration.unresolved:
            unsafe_name = any(safe_key(t) != str(t) for t in declaration.tokens if isinstance(t, str))
            report['issues'].append({'code': 'FIELD_NAME_UNSUPPORTED' if unsafe_name else 'FIELD_CONTEXT_UNRESOLVED',
                'artifact': declaration.sources[0]['artifact'], 'at': declaration.sources[0]['at'],
                'detail': 'Field name exceeds supported metadata bounds.' if unsafe_name else
                          'Declared field has no unambiguous semantic role; no type is inferred from neighboring names.'})
        if on_progress and index % 256 == 0:
            on_progress()
    payload = _mapping_payload(document, service, report)
    if report['issues'] or any(f['state'] == 'unresolved' for f in report['fields']):
        report['status'] = 'partial'
    report['coverage'] = {'status': report['status'], 'apis_total': len(extraction.coverage),
        'apis_processed': len(extraction.coverage), 'apis_unprocessed': 0,
        'inspected_declarations': len(report['fields']),
        'unresolved_declarations': sum(f['state'] == 'unresolved' for f in report['fields']),
        'issue_codes': sorted({i['code'] for i in report['issues']})}
    unresolved = Counter((f['target']['api']['service'], f['target']['api']['method'],
                          f['target']['api']['path'], f['target']['operation_at'])
                         for f in report['fields'] if f['state'] == 'unresolved')
    for api in report['api_coverage']:
        identity = api['api']
        api['unresolved_declarations'] = unresolved[(identity['service'], identity['method'],
                                                   identity['path'], api['operation_at'])]
    return report, cfg, payload


def _mapping_payload(document, service, report):
    grouped = defaultdict(list)
    for decision in report['fields']:
        target = decision['target']
        direction, part = target['location'].split('.', 1)
        path = [s['property'] if 'property' in s else '[]' if 'items' in s else '{key}' for s in target['path']]
        row = dict(direction=direction, part=part, field_path=path,
                   status_code=target['status_code'], mime_type=target['media_type'])
        grouped[(target['api']['method'], target['api']['path'], field_key(row))].append(decision)
    payload, exposed = [], set()

    def append(method, path, row):
        key = (method, path, field_key(row))
        if key in exposed:
            return
        exposed.add(key)
        decisions = grouped.get(key, [])
        typed = {digest(d['target']['path']) for d in decisions}
        ambiguous = len(typed) > 1
        labels = sorted({m['type_id'] for d in decisions if d['state'] == 'detected'
            for m in d['matches'] if not m['excluded']}) if not ambiguous else []
        payload.append({**{k: row[k] for k in ('direction', 'part', 'field_path', 'status_code', 'mime_type')},
                        'service': service, 'method': method, 'path': path,
                        'labels': labels, 'field_matched': bool(labels)})
        if ambiguous or not decisions:
            report['issues'].append({'code': 'MAPPING_FIELD_UNRESOLVED', 'artifact': 'OpenAPI/' + service + '.json',
                'at': decisions[0]['target']['schema_at'] if decisions else '',
                'detail': 'Shared field key is ambiguous or has no declaration decision.'})

    for path, method, _ in openapi_operations(document):
        for row in flatten_fields(document, path=path, method=method).rows:
            append(method, path, row)
    # Body-root formats use the same empty-path contract as code classification.
    for (method, path, key), decisions in grouped.items():
        if (method, path, key) not in exposed and any(d['state'] == 'detected' for d in decisions):
            direction, part, field_path, status, media = key
            append(method, path, dict(direction=direction, part=part, field_path=list(field_path),
                                      status_code=status, mime_type=media))
    return payload
