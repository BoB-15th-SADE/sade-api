"""A bounded native middleware model respects passive options and request methods."""

from .test_node_proxy_receivers import receiver_scan


def test_static_passive_parsers_preserve_the_receiver_path():
    _, edge = receiver_scan(backend="const e=require('express');"
        "app.use(e.json({limit:'1mb'}));app.use(e.urlencoded({extended:true,limit:'1mb'}));"
        "app.use('/app-events',(q,s)=>s.json({}));app.listen(8001);")
    assert edge['http_call']['forwarding']['resolution'] == 'resolved'


def test_default_static_only_passes_non_get_head_requests():
    for method, resolution in (('post', 'resolved'), ('get', 'unresolved'), ('head', 'unresolved')):
        _, edge = receiver_scan(method=method, backend="app.use(require('express').static('public'));"
            "app.use('/app-events',(q,s)=>s.json({}));app.listen(8001);")
        assert edge['http_call']['forwarding']['resolution'] == resolution


def test_default_cors_options_never_becomes_a_forwarded_receiver():
    for location in ('gateway', 'backend'):
        for method, resolution in (('post', 'resolved'), ('options', 'unresolved')):
            middleware = "app.use(require('cors')());"
            source = (middleware + "app.use('/edge',require('express-http-proxy')('http://backend:8001'));app.listen(8000);"
                      if location == 'gateway' else middleware +
                      "app.use('/app-events',(q,s)=>s.json({}));app.listen(8001);")
            _, edge = receiver_scan(method=method, **{location: source})
            assert edge['http_call']['forwarding']['resolution'] == resolution


def test_parser_callbacks_unknown_options_and_changed_native_identity_stay_unverified():
    for middleware in (
        "app.use(e.json({verify(q,s,b){q.url='/other'}}));",
        "app.use(e.json({reviver(k,v){return v}}));",
        "app.use(e.json({type:q=>true}));",
        "app.use(e.json({...options}));",
        "app.use(e.json({unmodelled:true}));",
        "e.json=()=>((q,s,n)=>{});app.use(e.json({limit:'1mb'}));",
    ):
        _, edge = receiver_scan(backend="const e=require('express');" + middleware +
            "app.use('/app-events',(q,s)=>s.json({}));app.listen(8001);")
        assert edge['http_call']['forwarding']['resolution'] == 'unresolved'
