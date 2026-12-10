"""Next.js Pages Router inventory for the documented NextAuth v4 default export."""
import json

import pytest

from tests.code_worker.test_next_app_router import scan


@pytest.mark.parametrize(
    ("version", "locked", "source_package", "methods"),
    [
        ("4.22.1", "4.22.1(next@13.3.2)(react@18.2.0)", "next-auth", {"GET", "POST"}),
        ("^4.24.13", None, "next-auth/next", {"GET", "POST"}),
        ("5.0.0-beta.25", None, "next-auth", {"*"}),
        ("^4.22.1 || ^5.0.0", None, "next-auth", {"*"}),
        ("^4.22.1 || ^5.0.0", "5.0.0", "next-auth", {"*"}),
        ("4.22.1", None, "other-library", {"*"}),
    ],
)
def test_default_nextauth_pages_handler_methods(version, locked, source_package, methods):
    files = {
        "package.json": json.dumps({"name": "web", "dependencies": {"next": "16.5.1", "next-auth": version}}),
        "pages/api/auth/[...nextauth].ts": f"import buildHandler from '{source_package}';\n"
                                          "export default buildHandler({providers: []});",
    }
    if locked:
        files["pnpm-lock.yaml"] = f"lockfileVersion: '6.0'\ndependencies:\n  next-auth:\n    version: {locked}\n"
    result = scan(files)
    rows = result["code_inventory.json"]["apis"]
    assert {row["method"] for row in rows} == methods
    assert {row["path"] for row in rows} == {"/api/auth/{nextauth}"}
    for row in rows:
        evidence = row["code"]["next_route"]
        assert evidence["method_resolved"] == (row["method"] != "*")
        assert evidence["handler_resolved"] is False
        assert evidence["catch_all"] == "required"
