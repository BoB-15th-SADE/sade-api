"""Only actually called, straight-line source startup supplies listener evidence."""

from .test_node_proxy_services import proxy_services


def test_called_async_startup_preserves_listen_before_error_subscription():
    source = """
async function initialize(){}
const StartServer=async()=>{
  await initialize();
  app.listen(8001,()=>{}).on('error',()=>{app.listen(9999);});
};
StartServer();
"""
    _, edge = proxy_services(source)
    assert edge['route']['service_target']['resolution'] == 'candidate'
    assert edge['route']['service_target']['service'] == 'backend'
    _, wrong = proxy_services(source, target='http://localhost:9999')
    assert wrong['route']['service_target']['resolution'] == 'unresolved'


def test_conditionally_invoked_startup_does_not_supply_listener_evidence():
    for invocation in ('runtimeFlag && StartServer();', 'if(runtimeFlag){StartServer();}'):
        _, edge = proxy_services('function StartServer(){app.listen(8001);}' + invocation)
        assert edge['route']['service_target']['resolution'] == 'unresolved'


def test_uncalled_or_external_callback_startup_is_not_assumed_to_run():
    for invocation in ('', 'setTimeout(StartServer,0);', 'Promise.resolve().then(StartServer);'):
        _, edge = proxy_services('function StartServer(){app.listen(8001);}' + invocation)
        assert edge['route']['service_target']['resolution'] == 'unresolved'


def test_creating_a_generator_does_not_execute_its_startup_body():
    for prefix in ('function*', 'async function*'):
        _, edge = proxy_services(prefix + ' start(){app.listen(8001);}start();')
        assert edge['route']['service_target']['resolution'] == 'unresolved'


def test_reassigned_startup_identifier_does_not_borrow_its_old_initializer():
    _, edge = proxy_services('let start=()=>{app.listen(8001);};start=()=>{};start();')
    assert edge['route']['service_target']['resolution'] == 'unresolved'
