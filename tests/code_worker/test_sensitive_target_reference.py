"""An explicit target API may equal the observed call; its identity still matters."""
import copy

import pytest

from .test_sensitive_boundaries import sample_bundle
from sade_code_worker.analysis.sensitive.validation import validate_bundle
from sade_code_worker.analysis.sensitive.pipeline import analyze


def linked_bundle():
    bundle = sample_bundle()
    inv, flow = bundle['inventory'], bundle['flow']
    target = copy.deepcopy(inv['apis'][0])
    target['service']['name'] = 'destination'
    inv['apis'].append(target)
    inv['scan']['status'] = 'partial'
    inv['scan']['issues'].append({'code': 'TEST_UNRESOLVED', 'at': '', 'detail': 'Fixture unknown metadata.'})
    spec = copy.deepcopy(next(iter(bundle['openapi'].values())))
    spec['info']['title'] = 'destination'
    bundle['openapi']['destination'] = spec
    source = next(k for k, v in flow['nodes'].items() if v['kind'] == 'service')
    flow['nodes']['destination'] = {'kind': 'service', 'name': 'destination',
        'evidence': [{'file': 'C.java', 'line': 1}]}
    ref = {'method': target['method'], 'path': target['path']}
    flow['edges'] = [{'kind': 'http_call', 'from': source, 'to': 'destination',
        'resolution': 'resolved', 'evidence': [{'file': 'C.java', 'line': 1}],
        'http_call': dict(ref, library='RestClient'), 'target_api': ref}]
    return bundle


def test_equal_target_and_call_are_accepted_and_original_is_preserved():
    bundle = linked_bundle()
    before = copy.deepcopy(bundle)
    validate_bundle(bundle)
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    assert len(report['api_coverage']) == 2
    assert all(api['processed'] for api in report['api_coverage'])
    assert bundle == before


@pytest.mark.parametrize('defect', ['api', 'node', 'repo'])
def test_target_identity_errors_are_still_rejected(defect):
    bundle = linked_bundle()
    if defect == 'api':
        bundle['flow']['edges'][0]['target_api']['path'] = '/missing'
    elif defect == 'node':
        bundle['flow']['edges'][0]['to'] = 'missing'
    else:
        bundle['flow']['repo']['commit'] = 'b' * 40
    with pytest.raises(ValueError):
        validate_bundle(bundle)
