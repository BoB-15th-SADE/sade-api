"""nginx configuration as the container sees it: files the image copies (Dockerfile COPY) or compose mounts somewhere
other than their repository folder, includes written with container paths, `set $v <url>; proxy_pass $v;`, envsubst
templates (`*.conf.template` anywhere, `*.template` under /etc/nginx/templates), server_name from a variable the scan
cannot read, and locations that answer a longer path themselves (return 404 / try_files) in front of a proxy prefix."""

from sade_code_worker.analysis.sensitive.validation import validate_bundle
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

BACKEND = {
    "core/package.json": '{"name": "core-svc", "dependencies": {"express": "4"}}',
    "core/src/app.js": (
        "const express = require('express');\nconst app = express();\n"
        "app.get('/api/items', (req, res) => res.json([]));\n"
        "app.get('/api/internal/stats', (req, res) => res.json({}));\n"
        "app.get('/health', (req, res) => res.send('ok'));\n"
        "app.listen(7000);\n"),
}


def _scan(files):
    artifacts = scan_snapshot(SourceSnapshot("example/shop", "https://github.com/example/shop", "b" * 40, None,
                                             {**BACKEND, **files}), "nginx-1")
    bundle = dict(inventory=artifacts["code_inventory.json"], flow=artifacts["code_flow.json"],
                  openapi={k[len("OpenAPI/"):-len(".json")]: v for k, v in artifacts.items() if k.startswith("OpenAPI/")})
    validate_bundle(bundle)
    return artifacts


def _routes(artifacts):
    flow = artifacts["code_flow.json"]
    return [(flow["nodes"][e["from"]]["name"], e["route"]["match"]["path"], flow["nodes"][e["to"]].get("name")
             or flow["nodes"][e["to"]].get("host"), e["evidence"][0]["file"])
            for e in flow["edges"] if e["kind"] == "route" and e["to"]]


def _exposure(artifacts):
    return {api["path"]: api.get("exposure", {}).get("status") for api in artifacts["code_inventory.json"]["apis"]}


# A: the image copies templates and snippets to a folder of its own and a script renders the templates; the proxy target
# is a variable set in the included snippet; the server name comes from the environment at start
COPIED = {
    "deploy/compose.yaml": (
        "services:\n"
        "  edge:\n    build:\n      context: ./proxy\n    ports:\n      - \"${PUBLIC_PORT:-443}:443\"\n"
        "    environment:\n      SITE_HOST: ${SITE_HOST:?set it}\n"
        "  core:\n    build: ../core\n"),
    "deploy/proxy/Dockerfile": (
        "FROM nginx:1.27-alpine\nCOPY main.conf /etc/nginx/nginx.conf\n"
        "COPY layouts/ /opt/edge/layouts/\nCOPY parts/ /opt/edge/\nCOPY render.sh /docker-entrypoint.d/50-render.sh\n"),
    "deploy/proxy/render.sh": "envsubst '$SITE_HOST' < /opt/edge/layouts/site.conf.template > /etc/nginx/conf.d/site.conf\n",
    "deploy/proxy/main.conf": "events {}\nhttp {\n  resolver 127.0.0.11;\n  include /etc/nginx/conf.d/*.conf;\n}\n",
    "deploy/proxy/layouts/site.conf.template": (
        "server {\n  listen 443 ssl;\n  server_name ${SITE_HOST};\n  root /srv/www;\n"
        "  location ^~ /api/internal/ { return 404; }\n"
        "  location ^~ /api/ { include /opt/edge/upstream.conf; }\n"
        "  location = /health { include /opt/edge/upstream.conf; }\n"
        "  location / { try_files $uri /index.html; }\n}\n"),
    "deploy/proxy/parts/upstream.conf": "set $backend http://core:7000;\nproxy_pass $backend;\nproxy_set_header Host $host;\n",
}

# B: the official image's template folder mounted by compose, a template that is not *.conf.template, a backend host
# from the compose environment and a relative include resolved from the nginx prefix
MOUNTED = {
    "docker-compose.yml": (
        "services:\n"
        "  gw:\n    image: nginx:1.27\n    ports: [\"80:80\"]\n"
        "    environment:\n      UPSTREAM_HOST: core\n"
        "    volumes:\n      - ./ops/gw/tpl:/etc/nginx/templates:ro\n      - ./ops/gw/common:/etc/nginx/common:ro\n"
        "  core:\n    build: ./core\n"),
    "ops/gw/tpl/site.template": (
        "server {\n  listen 80;\n  server_name shop.example.com;\n"
        "  location /api/ { include common/forward.conf; proxy_pass http://${UPSTREAM_HOST}:7000; }\n"
        "  location /api/internal { deny all; return 403; }\n}\n"),
    "ops/gw/common/forward.conf": "proxy_set_header X-Real-IP $remote_addr;\n",
}

# C: locations and the upstream live in files a glob include pulls in; one location includes a file that is not in the
# repository (its proxy_pass is not known: said, not guessed)
GLOBBED = {
    "infra/compose.yml": "services:\n  front:\n    build: ./web\n    ports: [\"8443:443\"]\n  core:\n    build: ../core\n",
    "infra/web/Dockerfile": "FROM nginx\nCOPY [\"nginx.conf\", \"/etc/nginx/nginx.conf\"]\nCOPY sites /etc/nginx/sites\n",
    "infra/web/nginx.conf": "http {\n  include sites/*.conf;\n}\n",
    "infra/web/sites/00-upstream.conf": "upstream core_pool { server core:7000; }\n",
    "infra/web/sites/10-app.conf": (
        "server {\n  listen 443 ssl;\n  server_name app.example.org;\n"
        "  location /api/ { proxy_pass http://core_pool; }\n"
        "  location /hooks/ { include /etc/nginx/private/hooks.conf; }\n}\n"),
}


def test_copied_templates_with_container_path_includes_and_a_set_variable():
    artifacts = _scan(COPIED)
    routes = _routes(artifacts)
    assert ("edge", "/api/", "core", "deploy/proxy/layouts/site.conf.template") in routes
    assert ("edge", "/health", "core", "deploy/proxy/layouts/site.conf.template") in routes
    exposure = _exposure(artifacts)
    assert exposure["/api/items"] == "UNKNOWN" and exposure["/health"] == "UNKNOWN"
    assert exposure["/api/internal/stats"] != "EXPOSED"          # nginx answers /api/internal/ itself (404)
    flow = artifacts["code_flow.json"]
    route = next(e["route"] for e in flow["edges"] if e["kind"] == "route" and e["route"]["match"]["path"] == "/api/")
    assert "host" not in route["match"] and "host" not in route          # ${SITE_HOST}: unknown, not the literal text
    candidate, blocked = route["access_scope_evidence"]
    assert (candidate["scope"], candidate["host"]) == ("unknown", "${SITE_HOST}")
    assert (blocked["disposition"], blocked["reason"]) == ("blocked", "gateway return 404")
    assert not any(issue["code"] == "GATEWAY_NOT_READ" for issue in flow["scan"]["issues"])


def test_a_template_the_official_image_renders_from_a_mounted_folder():
    artifacts = _scan(MOUNTED)
    assert ("gw", "/api/", "core", "ops/gw/tpl/site.template") in _routes(artifacts)
    exposure = _exposure(artifacts)
    assert exposure["/api/items"] == "UNKNOWN"
    assert exposure["/api/internal/stats"] != "EXPOSED"


def test_glob_includes_upstreams_in_another_file_and_an_include_that_is_not_in_the_repository():
    artifacts = _scan(GLOBBED)
    assert ("front", "/api/", "core", "infra/web/sites/10-app.conf") in _routes(artifacts)
    assert _exposure(artifacts)["/api/internal/stats"] == "UNKNOWN"
    skipped = artifacts["code_flow.json"]["routing"]["skipped"]
    assert any(item["file"] == "infra/web/sites/10-app.conf" and "not in the repository" in item["reason"]
               for item in skipped)


def _configured_routes(content):
    files = {
        "sade-routing.yml": (
            "gateways:\n  - {name: edge, kind: nginx, env: prod, role: edge, files: [edge/nginx.conf]}\n"
            "services:\n  - {name: core-svc, exposure: internal}\n"),
        "edge/nginx.conf": content,
    }
    return [edge["route"] for edge in _scan(files)["code_flow.json"]["edges"] if edge["kind"] == "route"]


def test_host_specific_block_and_forward_remain_separate():
    routes = _configured_routes(
        "server { server_name web.example; location /api/ { proxy_pass http://core-svc; }\n"
        "location ^~ /api/internal/ { return 403; } }\n"
        "server { server_name admin.example; location /api/ { proxy_pass http://core-svc; } }")
    facts = [fact for route in routes for fact in route["access_scope_evidence"]]
    assert {(f["host"], f["disposition"], f["scope"], f["match"]["path"]) for f in facts} == {
        ("web.example", "forward", "public", "/api/"), ("web.example", "blocked", "unknown", "/api/internal/"),
        ("admin.example", "forward", "public", "/api/")}


def test_host_independent_entry_and_access_controls():
    routes = _configured_routes(
        "server { location /api/ { proxy_pass http://core-svc; } "
        "location = /health { limit_except GET { deny all; } proxy_pass http://core-svc; } }")
    facts = {r["match"]["path"]: r["access_scope_evidence"][0] for r in routes}
    assert (facts["/api/"]["host_independent"], facts["/api/"]["scope"]) == (True, "public")
    assert (facts["/health"]["controls"][0]["value"], facts["/health"]["scope"]) == ("GET", "unknown")


def test_a_block_only_virtual_host_keeps_its_own_decision():
    routes = _configured_routes(
        "server { server_name web.example; location /api/ { return 404; } }\n"
        "server { server_name admin.example; location /api/ { proxy_pass http://core-svc; } }")
    allow, deny = routes[0]["access_scope_evidence"]
    assert (allow["host"], allow["scope"]) == ("admin.example", "public")
    assert (deny["host"], deny["disposition"], deny["reason"]) == ("web.example", "blocked", "gateway return 404")


def test_a_more_specific_proxy_overrides_the_broad_forwarding_decision():
    routes = _configured_routes(
        "server { server_name web.example; location /api/ { proxy_pass http://core-svc; }\n"
        "location /api/internal { deny all; proxy_pass http://other; } }")
    parent = next(r for r in routes if r["match"]["path"] == "/api/")
    assert parent["access_scope_evidence"][1]["disposition"] == "overridden"
    child = next(r for r in routes if r["match"]["path"] == "/api/internal")
    assert child["access_scope_evidence"][0]["disposition"] == "blocked"


def test_an_upstream_of_several_instances_of_one_service_built_by_a_shared_dockerfile():
    # services/Dockerfile builds each service by a build arg; two containers run the core image behind one upstream
    files = {
        "core/package.json": BACKEND["core/package.json"], "core/src/app.js": BACKEND["core/src/app.js"],
        "Dockerfile": "FROM node:20\nARG SERVICE\nCOPY ${SERVICE} /app\n",
        "compose.yaml": (
            "services:\n"
            "  gw:\n    image: nginx:1.27\n    ports: ['8080:80']\n"
            "    volumes: ['./nginx.conf:/etc/nginx/nginx.conf:ro']\n"
            "  core-1:\n    build: { context: ., args: { SERVICE: core } }\n    image: shop/core:local\n"
            "  core-2:\n    image: shop/core:local\n"),
        "nginx.conf": ("events {}\nhttp {\n  upstream core_pool { server core-1:7000; server core-2:7000; }\n"
                       "  server {\n    listen 80;\n    location /api/ { proxy_pass http://core_pool; }\n  }\n}\n"),
    }
    artifacts = scan_snapshot(SourceSnapshot("example/shop", "https://github.com/example/shop", "b" * 40, None, files),
                              "nginx-pool")
    assert [(gateway, path, target) for gateway, path, target, _ in _routes(artifacts)] == [("gw", "/api/", "core-svc")]
