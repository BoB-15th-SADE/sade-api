"""Source call budgets and pure producers preserve consumed response values."""

from .test_node_service_returns import response


COUNT = {'type':'object', 'properties':{'count':{'type':'integer'}}}


def test_source_call_depth_is_separate_from_return_expression_depth():
    assert response('function leaf(){return {count:1}}'
                    'function middle(){return leaf()}'
                    'exports.load=async()=>({data:middle()});') == COUNT


def test_consumed_source_return_adopts_nested_promises():
    assert response('async function leaf(){return {count:1}}'
                    'async function middle(){return leaf()}'
                    'exports.load=()=>middle();', body='res.json(await svc.load())') == COUNT


def test_awaiting_a_return_does_not_await_object_properties():
    assert response('async function leaf(){return 1}'
                    'exports.load=async()=>({data:{count:leaf()}});') == {
        'type':'object', 'properties':{'count':{'state':'unresolved'}}}


def test_unawaited_async_source_return_is_still_unknown():
    assert response('async function leaf(){return {count:1}}'
                    'exports.load=async()=>leaf();', body='res.json(svc.load())') == {'state':'unresolved'}


def test_source_call_chain_and_recursion_remain_bounded():
    functions = 'function f0(){return {count:1}}' + ''.join(
        f'function f{i}(){{return f{i-1}()}}' for i in range(1, 7))
    assert response(functions+'exports.load=()=>f6();', body='res.json(await svc.load())') == {'state':'unresolved'}
    assert response('function again(){return again()}'
                    'exports.load=()=>again();', body='res.json(await svc.load())') == {'state':'unresolved'}


def test_expression_nesting_still_has_an_inference_budget():
    value = '1'
    for _ in range(12):
        value = '{nested:'+value+'}'
    schema = response('exports.load=()=>'+value+';', body='res.json(svc.load())')
    while 'nested' in schema.get('properties', {}):
        schema = schema['properties']['nested']
    assert schema == {'state':'unresolved'}
