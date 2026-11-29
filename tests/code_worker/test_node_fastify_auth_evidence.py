import json

from sade_code_worker.analysis.sensitive.validation import validate
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def test_fastify_auth_uses_policy_branches_and_credential_checks():
    files = {
        "package.json": json.dumps({"name": "api", "dependencies": {"fastify": "5"}}),
        "src/index.ts": """
            import Fastify from "fastify";
            import { read } from "./identity";
            const app = Fastify();
            const choices = {
              x: { path: "/first", sentinel: "red" },
              y: { path: "/second", sentinel: "blue" },
              z: { path: "/third", sentinel: "green" },
            };
            function attach(label, implementation) {
              const selected = choices[label];
              app.route({ method: "GET", url: selected.path, handler: async (r, out) => {
                let identity = null;
                if (selected.sentinel === "red" || selected.sentinel === "blue") {
                  identity = await read(r);
                  if (!identity && selected.sentinel === "red") return out.code(401).send({});
                }
                return implementation(identity);
              }});
            }
            attach("x", async () => 0);
            attach("y", async () => 0);
            attach("z", async () => 0);
            app.get("/feature", async (r, out) => {
              if (r.query.feature && !r.headers.authorization) return out.code(401).send({});
              return 1;
            });
            app.get("/origin", async (r, out) => {
              if (!r.headers.origin) return out.code(403).send({});
              return 1;
            });
            app.get("/early", async (r, out) => {
              if (r.query.shortCircuit) return 1;
              if (!r.headers.authorization) return out.code(401).send({});
              return 2;
            });
            app.get("/inverted", async (r, out) => {
              const missing = !r.headers.authorization;
              if (!missing) return out.code(401).send({});
              return 1;
            });
            app.get("/hook", { preHandler: async (r, out) => {
              if (!r.headers.authorization) return out.code(401).send({});
            } }, async () => 1);
            app.listen({ port: 3000 });
        """,
        "src/identity.ts": "export async function read(r) { return r.cookies['sid'] ?? null; }",
    }
    snap = SourceSnapshot("acme/sample", "https://github.com/acme/sample", "a" * 40, None, files)
    artifacts = scan_snapshot(snap, "auth-evidence")
    inventory = artifacts["code_inventory.json"]
    validate("inventory", inventory)
    evidence = {api["path"]: api["code"]["auth_evidence"] for api in inventory["apis"]}
    assert {path: value["mode"] for path, value in evidence.items()} == {
        "/first": "required", "/second": "optional", "/third": "anonymous",
        "/feature": "unknown", "/origin": "unknown", "/early": "unknown",
        "/inverted": "unknown", "/hook": "required",
    }
    assert evidence["/first"]["declarations"][0]["name"] == "sentinel"
    assert any(check["file"] == "src/index.ts" and check["kind"] == "401" for check in evidence["/first"]["checks"])
    assert any(check["file"] == "src/identity.ts" for check in evidence["/first"]["checks"])
    assert evidence["/third"]["checks"] == []
    assert evidence["/origin"]["checks"] == []
