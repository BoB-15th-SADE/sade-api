# Express authentication golden review

Base: `8c9f010` (main, including #239). Authentication hunks were extracted from
`87dea7463a00d058b56e0ee00d2b5527c43618ab`; unrelated source features were omitted.
This extraction adds Express authentication proofs and OpenAPI security metadata. It does not expand validation, model,
privacy, proxy, or flow analysis.

The digest update changes 127 existing test entries and adds 532 authentication
regression entries. Existing tests were selected from the golden-check failures;
recording did not cover the rest of the suite. Unread or mutated middleware
arrays and replaced library namespaces now keep the authentication proof unknown;
the added regressions also cover imports, aliases, and neutral middleware.

For those 127 existing cases, the complete scan artifacts were captured on both
the base and this branch with `PYTHONHASHSEED=0` and Python 3.12. Recursive JSON
comparison found only:

- 352 added Express `code.auth_evidence` values;
- 313 OpenAPI operation `security` changes;
- 22 OpenAPI operation `x-sade-authentication` changes;
- 153 OpenAPI scan issue list changes involving `SECURITY_UNRESOLVED`.

After removing only Express authentication evidence, OpenAPI security and
authentication annotations, and `SECURITY_UNRESOLVED` issues, every paired
artifact was equal. Flow, privacy, schemas, and non-Express inventory data were
unchanged, including mixed-language fixtures.

The four IR snapshots (`express_shop`, `link_rules_shop`, `name_clash_shop`, and
`polyglot_shop`) changed only at the same authentication fields (34 JSON paths).
Their derived metrics change only in the auth counts, and their answer diffs
change only in route-auth judgements. Full snapshot and shadow assertions remain
in place. Source-read public routes now have explicit anonymous evidence, while
source guards have required evidence; no answer files were changed.

Verification uses the CI flags:

```sh
TMPDIR=/private/tmp PYTHONHASHSEED=0 SADE_GOLDEN=check PYTHONPATH=$PWD \
  uv run --python 3.12 pytest tests/code_worker -q
```

`TMPDIR=/private/tmp` normalizes macOS's `/tmp` symlink for repository fixtures;
CI uses Linux. CommonJS arrow functions delegating through lexical `this` remain
unknown until the separate CommonJS receiver work is included.
