"""Generate independent Route Handler sources and official OpenAPI uploads for the fixture."""
import hashlib
import json
import re

from evidence import ENVIRONMENT
from .catalog import ACCOUNT, CARD, CONSENT, FRAUD, IDENTITY, LEDGER, NOTICE, PARTNER, TRANSFER

FIELDS = {
    TRANSFER: (["fromAccount", "toAccount", "amount", "currency"], ["transferId", "status"]),
    PARTNER: ([], ["accountId", "accountNumber", "currency", "availableBalance", "consentId"]),
    IDENTITY: (["residentRegistrationNumber", "verificationRef"], ["verificationId", "status"]),
    LEDGER: (["transferId", "amount", "currency"], ["postingId"]),
    FRAUD: (["transferId", "amount"], ["decision"]),
    NOTICE: (["email", "transferId"], ["deliveryId"]),
    CARD: (["maskedCardNumber", "merchantId", "amount"], ["authorizationId"]),
    CONSENT: ([], ["consentId", "status"]),
    ACCOUNT: ([], ["accountId", "availableBalance"]),
}

def fields(op):
    if op.identity not in FIELDS and op.method == "POST":
        extras = {"customer-service": "email", "identity-service": "residentRegistrationNumber", "account-service": "accountNumber",
                  "access-service": "accessToken", "card-service": "maskedCardNumber",
                  "lending-service": "annualIncome", "notification-service": "email"}
        if op.service in extras:
            return ["instructionRef", extras[op.service]], ["reference", "status"]
    return FIELDS.get(op.identity, (["instructionRef"] if op.method == "POST" else [],
                                   ["status"] if op.path.endswith("/status") else ["reference", "status"]))

def schema(names):
    return {"type": "object", "properties": {k: {"type": "number" if k in {"amount","availableBalance"} else "string"} for k in names}}

def specification(service, operations):
    paths = {}
    for op in operations:
        if not op.spec:
            continue
        request, response = fields(op)
        doc = {"summary": op.method + " " + op.path,
               "responses": {"200": {"description": "Bank response", "content": {"application/json": {"schema": schema(response)}}}}}
        params = re.findall(r"\{(\w+)\}", op.path)
        if params:
            doc["parameters"] = [{"in": "path", "name": p, "required": True, "schema": {"type":"string"}} for p in params]
        if request:
            doc["requestBody"] = {"required": True, "content": {"application/json": {"schema": schema(request)}}}
        paths.setdefault(op.path, {})[op.method.lower()] = doc
    return {"openapi": "3.0.3", "info": {"title": service, "version": "1.0.0"},
            "security": [{"accessToken": []}], "components": {"securitySchemes": {"accessToken": {"type":"http", "scheme":"bearer"}}},
            "paths": paths}

def code_commit(files):
    # Content-addressed synthetic revision. It is not presented as an upstream Git object.
    return hashlib.sha1(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def _ledger(operations):
    lines = [
        "package bank.ledger", "import org.springframework.web.bind.annotation.*",
        "import org.springframework.jdbc.core.JdbcTemplate",
        "import org.springframework.security.access.prepost.PreAuthorize", "@RestController",
        "class LedgerController(private val jdbc: JdbcTemplate) {",
    ]
    for i, op in enumerate(operations):
        if not op.code:
            continue
        method = op.method.capitalize()
        lines.append('    @PreAuthorize("isAuthenticated()")')
        lines.append(f'    @{method}Mapping(value = ["{op.path}"], produces = ["application/json"])')
        if op.identity == LEDGER:
            lines += ['    fun postEntry(@RequestBody entry: Posting): PostingReceipt {',
                      '        jdbc.update("INSERT INTO postings (transfer_id, amount) VALUES (?, ?)", entry.transferId, entry.amount)',
                      '        return PostingReceipt(entry.transferId)', '    }']
        else:
            params = ", ".join(f'@PathVariable("{key}") {key}: String' for key in re.findall(r"\{(\w+)\}", op.path))
            lines += [f'    fun operation{i}({params}): LedgerStatus {{ return LedgerStatus("available") }}']
    lines += ['}', 'data class PostingReceipt(val postingId: String)', 'data class LedgerStatus(val status: String)', 'data class Posting(val transferId: String, val amount: Long, val currency: String)']
    return {"settings.gradle.kts": 'rootProject.name = "ledger-service"',
            "build.gradle.kts": 'plugins { kotlin("jvm") version "1.9.25"; id("org.springframework.boot") version "3.3.5" }',
            "src/main/resources/application.yml": 'spring:\n  application:\n    name: ledger-service\n  datasource:\n    url: jdbc:postgresql://ledger-db:5432/ledger',
            "src/main/kotlin/bank/ledger/LedgerController.kt": "\n".join(lines)}

def source_files(service, operations):
    if service == "ledger-service":
        return _ledger(operations)
    package = {"name": service,"version":"1.0.0","main":"app.js","dependencies":{"fastify":"5.4.0"}}
    lines = ["const app = require('fastify')({exposeHeadRoutes: false})"]
    collection = {"account-service":"accounts", "fraud-service":"screenings", "lending-service":"applications", "merchant-service":"merchants"}.get(service)
    if collection:
        package["dependencies"]["mongoose"] = "8.12.1"
        host = service.removesuffix("-service") + "-db"
        lines.extend(["const mongoose = require('mongoose')",
                      f"mongoose.connect('mongodb://{host}:27017/{collection}')",
                      f"const Record = mongoose.model('Record', new mongoose.Schema({{reference: String}}), '{collection}')"])
    if service == "partner-service":
        package["dependencies"]["@meridian/account-access"] = "1.0.0"
        lines.append("app.register(require('@meridian/account-access'))")
    for op in operations:
        if not op.code or op.identity == PARTNER:
            continue
        request, response = fields(op)
        io = {"response": {"200": schema(response)}}
        if parameters := re.findall(r"\{(\w+)\}", op.path):
            io["params"] = schema(parameters)
        if request:
            io["body"] = schema(request)
        path = re.sub(r"\{(\w+)\}", r":\1", op.path)
        lines.append(f"app.{op.method.lower()}('{path}', {{ schema: {json.dumps(io)} }}, async function handle(request, reply) {{")
        lines.append("  if (!request.headers.authorization) return reply.code(401).send()")
        if collection and op.method == "POST":
            lines.append("  await Record.create({reference: request.body.instructionRef})")
        elif collection and op.method == "GET":
            lines.append("  await Record.find({reference: request.params.id})")
        if op.identity == TRANSFER:
            lines += ["  await fetch('http://fraud-service/internal/v1/transaction-checks', {method:'POST',body:JSON.stringify(request.body)})",
                      "  await fetch('http://ledger-service/internal/v1/ledger/entries', {method:'POST',body:JSON.stringify(request.body)})",
                      "  await fetch('http://notification-service/internal/v1/delivery-orders', {method:'POST',body:JSON.stringify(request.body)})"]
        elif op.identity == CARD:
            lines += ["  await fetch('https://clearing.network.example/authorizations', {method:'POST', body:JSON.stringify(request.body)})"]
        elif op.identity == IDENTITY:
            lines += ["  await fetch('https://identity-registry.example/verifications', {method:'POST', body:JSON.stringify(request.body)})"]
        elif op.identity == NOTICE:
            lines += ["  await fetch('https://dispatch.example/messages', {method:'POST', body:JSON.stringify(request.body)})"]
        response_expr = ", ".join(f"{field}: " + ("45" if field == "availableBalance" else "'recorded'") for field in response)
        lines.extend(["  return {" + response_expr + "}", "})"])
    lines.append("app.listen({port: 3000})")
    files = {"package.json":json.dumps(package), "app.js":"\n".join(lines)}
    if service in ("transfer-service", "partner-service"):
        partner = service == "partner-service"
        gateway = "partner-gateway" if partner else "mobile-gateway"
        prefix = "/open-banking/" if partner else "/v1/transfers"
        controls = "allow 198.51.100.0/24; deny all;" if partner else "deny 192.0.2.199; allow all;"
        files["sade-routing.yml"] = (
            f"gateways:\n  - {{name: {gateway}, kind: nginx, env: {ENVIRONMENT}, role: edge, files: [edge/nginx.conf]}}\n"
            f"services:\n  - {{name: {service}, exposure: internal}}\n")
        files["edge/nginx.conf"] = (f"server {{ server_name {gateway}.bank.example;\n"
                                  f"location {prefix} {{ {controls} proxy_pass http://{service}; }}\n}}")
    return files
