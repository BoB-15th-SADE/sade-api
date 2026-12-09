from .test_node_scan import FLOWS, _app, _scan


def test_prisma_config_matches_its_schema_and_reports_only_real_environment_names():
    files = dict(FLOWS)
    files["prisma/schema.prisma"] = 'datasource db { provider = "postgresql" }'
    config = """import { defineConfig, env } from 'prisma/config';
export default defineConfig({schema: 'prisma/schema.prisma', datasource: {url: env('DATABASE_URL')}});"""
    for source, expected, reason in [
        (config, "pg", None),
        (config.replace("env('DATABASE_URL')", "process.env.DATABASE_URL"), "pg", None),
        (config.replace("env('DATABASE_URL')", "process.env.UNSET"), None, 'env("UNSET")'),
        (config.replace("env('DATABASE_URL')", "'postgresql://config-db/users'"), "config-db", None),
        (config.replace("DATABASE_URL", "UNSET"), None, 'env("UNSET")'),
        (config.replace("prisma/schema.prisma", "other/schema.prisma"), None, "missing"),
    ]:
        files["prisma.config.ts"] = source
        flow = _scan(files)["code_flow.json"]
        edge = next(e for e in flow["edges"] if e.get("entry_api") and
                    e.get("database", {}).get("tables") == [{"name": "user"}])
        assert (flow["nodes"][edge["to"]]["host"] if edge["to"] else None) == expected
        if reason:
            assert any(reason in i["detail"] for i in flow["scan"]["issues"])
        assert all('env("?")' not in issue["detail"] for issue in flow["scan"]["issues"])


def test_prisma_client_adapter_uses_runtime_destination_before_cli_config():
    files = _app("users", deps={"express":"4", "@prisma/client":"7", "@prisma/adapter-pg":"7"})
    files["app.js"] = """
const { PrismaClient } = require('@prisma/client');
const { PrismaPg } = require('@prisma/adapter-pg');
const adapter = new PrismaPg({connectionString: process.env.RUNTIME_URL});
const db = new PrismaClient({adapter});
const app = require('express')();
app.get('/users', async (req, res) => res.json(await db.user.findMany()));
app.listen(3000);
"""
    files["prisma/schema.prisma"] = 'datasource db { provider = "postgresql" }'
    files["prisma.config.ts"] = """import {defineConfig} from 'prisma/config';
export default defineConfig({datasource:{url:'postgresql://cli/db'}});"""
    for deployed in (True, False):
        if deployed:
            files["docker-compose.yml"] = "services:\n  users:\n    build: .\n    environment:\n      RUNTIME_URL: postgresql://runtime/db"
        else:
            files.pop("docker-compose.yml")
        flow = _scan(files)["code_flow.json"]
        edge, = [e for e in flow["edges"] if e["kind"] == "database_access" and e.get("entry_api")]
        assert (flow["nodes"][edge["to"]]["host"] if edge["to"] else None) == ("runtime" if deployed else None)
