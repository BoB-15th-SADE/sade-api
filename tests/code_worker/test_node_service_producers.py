"""Source call budgets and pure producers preserve consumed response values."""

import pytest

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


@pytest.mark.parametrize('asynchronous', [False, True])
def test_pure_local_producer_result_reaches_an_object_wrapper(asynchronous):
    source = ('async ' if asynchronous else '') + 'function leaf(){return {count:1}}'
    source += 'function wrap(data){return {data}}exports.load=async()=>{const data='
    source += ('await ' if asynchronous else '') + 'leaf();return wrap(data)};'
    assert response(source) == COUNT


def test_pure_producer_and_wrapper_chains_retain_the_actual_value():
    assert response('function leaf(){return {count:1}}'
                    'function middle(){const value=leaf();return value}'
                    'function inner(data){return {data}}'
                    'function wrap(data){return inner(data)}'
                    'exports.load=async()=>{const data=middle();return wrap(data)};') == COUNT


def test_pure_producer_can_use_a_closed_argument_and_local_value():
    assert response('function leaf(value){const data={count:value};return data}'
                    'function wrap(data){return {data}}'
                    'exports.load=async()=>{const data=leaf(1);return wrap(data)};') == COUNT


def test_unread_effects_mutations_captures_and_serializers_remain_unknown():
    for producer, after in (
        ('function leaf(){return opaque()}', ''),
        ('function leaf(){const value={count:1};value.count=opaque();return value}', ''),
        ('const shared={count:1};shared.count=opaque();function leaf(){return shared}', ''),
        ("function leaf(){return {count:1,toJSON(){return 'other'}}}", ''),
        ('function leaf(){return {count:1}}', 'opaque(data);'),
    ):
        schema = response(producer+'function wrap(data){return {data}}'
                          'exports.load=async()=>{const data=leaf();'+after+'return wrap(data)};')
        assert schema == {'state':'unresolved'}, producer


def test_raw_request_argument_does_not_gain_an_invented_type():
    assert response('function leaf(value){return {count:value}}function wrap(data){return {data}}'
                    'exports.load=value=>{const data=leaf(value);return wrap(data)};',
                    body='const {data}=svc.load(req.body);res.json(data)') == {'state':'unresolved'}


def test_generator_return_is_not_the_value_of_calling_the_generator():
    assert response('exports.load=function*(){return {count:1}};',
                    body='res.json(await svc.load())') == {'state':'unresolved'}


@pytest.mark.parametrize('default', ["(data.count='changed')", 'mutate(data)'])
def test_unread_parameter_defaults_can_mutate_a_producer_value(default):
    assert response('function leaf(){return {count:1}}function wrap(data){return {data}}'
                    'function mark(data,side='+default+'){return 0}'
                    'exports.load=()=>{const data=leaf();mark(data);return wrap(data)};') == {'state':'unresolved'}
