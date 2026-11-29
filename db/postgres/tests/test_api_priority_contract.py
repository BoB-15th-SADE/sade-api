"""PRIO-01 contract and additive-migration checks; no application conftest.

Offline: python db/postgres/tests/test_api_priority_contract.py
DB: set SADE_PRIORITY_RUNTIME_FILE to S0's private runtime JSON, then run.
Only testDatabases.contract on loopback /contract_test is accepted. All DB
DDL/data/history changes are rolled back; no schemas, tables or volumes are reset.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import nullcontext
from unittest.mock import patch
from urllib.parse import urlparse

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[3]
CONTRACTS = ROOT / "docs" / "contracts"
MIGRATIONS = ROOT / "db" / "postgres" / "migrations"
MIGRATION = MIGRATIONS / "202611151000_api_priority.sql"
SCHEMA = json.loads((CONTRACTS / "api_priority.schema.json").read_text(encoding="utf-8"))
EXAMPLES = json.loads((CONTRACTS / "api_priority_examples.json").read_text(encoding="utf-8"))


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.validator = Draft202012Validator(SCHEMA)

    def test_schema_and_stored_examples(self):
        self.validator.check_schema(SCHEMA)
        for name, value in EXAMPLES["stored_examples"].items():
            with self.subTest(example=name):
                self.validator.validate(value)

    def test_fixtures_have_unique_ids_and_three_state_inputs(self):
        # Fixed expected outputs belong to S3's future decision-engine suite.
        cases = EXAMPLES["cases"]
        self.assertEqual(len(cases), len({c["id"] for c in cases}))
        self.assertGreaterEqual(len(cases), 25)
        signal_schema = SCHEMA["properties"]["signals"]
        context_schema = SCHEMA["properties"]["context"]
        for case in cases:
            with self.subTest(case=case["id"]):
                Draft202012Validator(signal_schema).validate(case["input"]["signals"])
                Draft202012Validator(context_schema).validate(case["input"]["context"])
                expected = case["expected"]
                value = copy.deepcopy(EXAMPLES["stored_examples"]["qualified_observation"])
                value.update(expected)
                value.update(case["input"])
                self.validator.validate(value)

    def test_illegal_status_grade_pairs(self):
        for grade, status, provisional in [
            ("P1", "provisional", True), ("P4", "provisional", True),
            ("P2", "unassessed", False), (None, "evaluated", False),
            ("P1", "evaluated", True),
        ]:
            with self.subTest(grade=grade, status=status, provisional=provisional):
                value = copy.deepcopy(EXAMPLES["stored_examples"]["qualified_observation"])
                value.update(grade=grade, status=status, provisional=provisional)
                self.assertFalse(self.validator.is_valid(value))

    def test_impossible_derived_signals_rejected(self):
        for signal, parent in [("U", "S"), ("O", "S"), ("M", "E")]:
            with self.subTest(signal=signal):
                value = copy.deepcopy(EXAMPLES["stored_examples"]["qualified_observation"])
                value["signals"].update({signal: True, parent: False})
                self.assertFalse(self.validator.is_valid(value))
        for context in ("public_access", "anonymous_allowed", "W"):
            value = copy.deepcopy(EXAMPLES["stored_examples"]["qualified_observation"])
            value["signals"].update(M=True, E=True)
            value["context"].update(public_access=True, anonymous_allowed=True, W=True)
            value["context"][context] = False
            self.assertFalse(self.validator.is_valid(value))

    def test_unknown_is_not_string_or_integer(self):
        for invalid in ("unknown", 0, 1, [], {}):
            value = copy.deepcopy(EXAMPLES["stored_examples"]["legacy_response"])
            value["signals"]["S"] = invalid
            self.assertFalse(self.validator.is_valid(value))

    def test_version_pair_and_matching_rule_level(self):
        value = copy.deepcopy(EXAMPLES["stored_examples"]["qualified_observation"])
        value["evidence_version"] = None
        self.assertFalse(self.validator.is_valid(value))
        value = copy.deepcopy(EXAMPLES["stored_examples"]["qualified_observation"])
        value["matched_rules"] = ["P2_SENSITIVE_EXTERNAL"]
        self.assertFalse(self.validator.is_valid(value))


@unittest.skipUnless(os.environ.get("SADE_PRIORITY_RUNTIME_FILE"), "private dedicated DB runtime not provided")
class MigrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import sys
        import psycopg
        from psycopg.types.json import Jsonb

        runtime = json.loads(Path(os.environ["SADE_PRIORITY_RUNTIME_FILE"]).read_text(encoding="utf-8-sig"))
        target = runtime["testDatabases"]["contract"]
        parsed = urlparse(target)
        if parsed.hostname not in ("127.0.0.1", "localhost", "::1") or parsed.path != "/contract_test":
            raise RuntimeError("Refusing target outside S0's loopback contract_test database")
        try:
            cls.conn = psycopg.connect(target, connect_timeout=5)
        except psycopg.Error:
            # Never include a private URL/credential in test output.
            raise RuntimeError("Dedicated contract database connection failed") from None
        cls.addClassCleanup(cls.cleanup)
        cls.Jsonb = Jsonb
        cls.conn.execute("SET LOCAL lock_timeout='5s'")
        cls.conn.execute("SET LOCAL statement_timeout='30s'")
        cls.preexisting_inventory = cls.conn.execute("SELECT to_regclass('result.inventory')").fetchone()[0]
        if cls.preexisting_inventory is None:
            # Use only canonical, non-destructive baseline DDL, never historical
            # DROP migrations, and roll this bootstrap back with the whole test.
            for name in ("0001_create_schemas.sql", "202611060307_result_tables.sql"):
                cls.conn.execute((MIGRATIONS / name).read_text(encoding="utf-8"))
        if cls.conn.execute(
            "SELECT 1 FROM information_schema.columns WHERE table_schema='result' "
            "AND table_name='inventory' AND column_name='priority_grade'"
        ).fetchone():
            raise RuntimeError("Contract test requires pre-priority schema; no reset performed")
        cls.run_id = "prio01-contract-check"
        cls.conn.execute(
            "INSERT INTO result.run(run_id,rule_version,status) VALUES (%s,'sensitive-existing','running')",
            (cls.run_id,),
        )
        cls.legacy = {"legacy": {"unchanged": True}, "sade.api_key": "legacy"}
        cls.insert("legacy", cls.legacy)
        cls.insert("legacy-null", {"sade.priority": None})
        sys.path.insert(0, str(ROOT / "libs" / "sade-common" / "src"))
        import sade_common.migrate as runner
        cls.runner = runner
        cls.temp = tempfile.TemporaryDirectory(prefix="sade-prio01-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.directory = Path(cls.temp.name)
        (cls.directory / MIGRATION.name).write_bytes(MIGRATION.read_bytes())
        with patch.object(runner, "connect", return_value=nullcontext(cls.conn)):
            cls.applied = runner.apply_migrations(cls.directory)

    @classmethod
    def cleanup(cls):
        try:
            cls.conn.rollback()
            if hasattr(cls, "preexisting_inventory"):
                restored = cls.conn.execute("SELECT to_regclass('result.inventory')").fetchone()[0]
                if restored != cls.preexisting_inventory:
                    raise AssertionError("Migration test did not restore original table state")
                if restored is not None:
                    if cls.conn.execute(
                        "SELECT 1 FROM information_schema.columns WHERE table_schema='result' "
                        "AND table_name='inventory' AND column_name='priority_grade'"
                    ).fetchone():
                        raise AssertionError("Priority migration survived test rollback")
        finally:
            cls.conn.rollback()
            cls.conn.close()

    @classmethod
    def insert(cls, key, payload, grade=None, status=None):
        columns = "run_id,api_key,service,method,path_template,status,has_sensitive,payload"
        values = [cls.run_id, key, "contract-fixture", "GET", "/" + key, "unknown", False, cls.Jsonb(payload)]
        # Pre-existing installation may have other mandatory search copies.
        available = {
            row[0] for row in cls.conn.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema='result' AND table_name='inventory'"
            )
        }
        for name, value in (("exposure", "unknown"), ("external", "unknown"),
                            ("auth_summary", "unknown"), ("sensitive_count", 0)):
            if name in available:
                columns += "," + name
                values.append(value)
        if status is not None:
            columns += ",priority_grade,priority_status"
            values.extend((grade, status))
        cls.conn.execute(
            "INSERT INTO result.inventory(" + columns + ") VALUES (" + ",".join(["%s"] * len(values)) + ")",
            values,
        )

    def setUp(self):
        self.conn.execute("SAVEPOINT prio01_test")

    def tearDown(self):
        # Tests leave no individual inserts/updates for subsequent test methods.
        self.conn.execute("ROLLBACK TO SAVEPOINT prio01_test")
        self.conn.execute("RELEASE SAVEPOINT prio01_test")

    def test_legacy_data_unchanged_and_version_separate(self):
        self.assertEqual(self.applied, [MIGRATION.name])
        rows = self.conn.execute(
            "SELECT api_key,payload,priority_grade,priority_status FROM result.inventory "
            "WHERE run_id=%s ORDER BY api_key", (self.run_id,)
        ).fetchall()
        self.assertEqual(rows, [
            ("legacy", self.legacy, None, "unassessed"),
            ("legacy-null", {"sade.priority": None}, None, "unassessed"),
        ])
        self.assertEqual(self.conn.execute(
            "SELECT rule_version,priority_rule_version FROM result.run WHERE run_id=%s",
            (self.run_id,),
        ).fetchone(), ("sensitive-existing", None))
        self.conn.execute("UPDATE result.run SET priority_rule_version='api-priority-v1' WHERE run_id=%s", (self.run_id,))
        self.assertEqual(self.conn.execute(
            "SELECT rule_version,priority_rule_version FROM result.run WHERE run_id=%s", (self.run_id,)
        ).fetchone(), ("sensitive-existing", "api-priority-v1"))

    def test_runner_replay_checksum_and_direct_sql_replay(self):
        before = self.conn.execute(
            "SELECT payload,priority_grade,priority_status FROM result.inventory WHERE run_id=%s ORDER BY api_key",
            (self.run_id,),
        ).fetchall()
        with patch.object(self.runner, "connect", return_value=nullcontext(self.conn)):
            self.assertEqual(self.runner.apply_migrations(self.directory), [])
        self.conn.execute(MIGRATION.read_text(encoding="utf-8"))
        after = self.conn.execute(
            "SELECT payload,priority_grade,priority_status FROM result.inventory WHERE run_id=%s ORDER BY api_key",
            (self.run_id,),
        ).fetchall()
        self.assertEqual(before, after)
        self.assertEqual(self.conn.execute(
            "SELECT sha256 FROM public.schema_migrations WHERE filename=%s", (MIGRATION.name,)
        ).fetchone()[0], hashlib.sha256(MIGRATION.read_bytes()).hexdigest())

    def test_old_writer_after_migration(self):
        self.insert("old-writer", {"old": True})
        self.assertEqual(self.conn.execute(
            "SELECT priority_grade,priority_status,payload FROM result.inventory WHERE run_id=%s AND api_key='old-writer'",
            (self.run_id,),
        ).fetchone(), (None, "unassessed", {"old": True}))

    def test_valid_new_pairs_and_replay_preserves_payload(self):
        for grade, status in [(None, "unassessed"), ("P1", "evaluated"),
                              ("P2", "evaluated"), ("P3", "evaluated"), ("P4", "evaluated"),
                              ("P2", "provisional"), ("P3", "provisional")]:
            priority = {"grade": grade, "status": status, "rule_version": "api-priority-v1"}
            self.insert(str(grade) + status, {"sade.priority": priority}, grade, status)
        before = self.conn.execute(
            "SELECT api_key,payload,priority_grade,priority_status FROM result.inventory WHERE run_id=%s ORDER BY api_key",
            (self.run_id,),
        ).fetchall()
        self.conn.execute(MIGRATION.read_text(encoding="utf-8"))
        self.assertEqual(before, self.conn.execute(
            "SELECT api_key,payload,priority_grade,priority_status FROM result.inventory WHERE run_id=%s ORDER BY api_key",
            (self.run_id,),
        ).fetchall())

    def assert_rejected(self, payload, grade=None, status="unassessed"):
        import psycopg
        with self.assertRaises(psycopg.errors.CheckViolation):
            with self.conn.transaction():
                self.insert("invalid", payload, grade, status)

    def test_invalid_grade_status_and_provisional_p1_p4(self):
        for grade, status in [("P0", "evaluated"), ("P1", "provisional"),
                              ("P4", "provisional"), ("P2", "unassessed"),
                              (None, "evaluated"), ("P2", "invalid")]:
            with self.subTest(grade=grade, status=status):
                self.assert_rejected(
                    {"sade.priority": {"grade": grade, "status": status, "rule_version": "api-priority-v1"}},
                    grade, status,
                )

    def test_json_null_missing_mismatch_and_wrong_types(self):
        for priority in [
            {}, [], "P1", True,
            {"grade": "P1", "status": None, "rule_version": "v1"},
            {"grade": "P1", "status": "evaluated", "rule_version": None},
            {"grade": "P1", "status": "evaluated", "rule_version": ""},
            {"grade": "P1", "status": "evaluated", "rule_version": 1},
            {"grade": None, "status": "evaluated", "rule_version": "v1"},
            {"grade": "P2", "status": "evaluated", "rule_version": "v1"},
            {"status": "evaluated", "rule_version": "v1"},
        ]:
            with self.subTest(priority=priority):
                self.assert_rejected({"sade.priority": priority}, "P1", "evaluated")
        self.assert_rejected({}, "P1", "evaluated")
        self.assert_rejected({"sade.priority": None}, "P1", "evaluated")
        self.assert_rejected({"sade.priority": {"grade": None, "status": None, "rule_version": "v1"}})

    def test_null_last_sort_indexes_and_tie_break(self):
        for key, grade in [("z", "P2"), ("a", "P2"), ("p1", "P1"), ("p4", "P4")]:
            self.insert(key, {"sade.priority": {"grade": grade, "status": "evaluated",
                                                "rule_version": "api-priority-v1"}}, grade, "evaluated")
        for direction, expected in [("ASC", ["p1", "a", "z", "p4", "legacy", "legacy-null"]),
                                    ("DESC", ["p4", "a", "z", "p1", "legacy", "legacy-null"])]:
            rows = self.conn.execute(
                "SELECT api_key FROM result.inventory WHERE run_id=%s "
                "ORDER BY (priority_grade IS NULL),COALESCE(priority_grade,'') " + direction + ",api_key",
                (self.run_id,),
            ).fetchall()
            self.assertEqual([row[0] for row in rows], expected)
        indexes = self.conn.execute(
            "SELECT indexname,indexdef FROM pg_indexes WHERE schemaname='result' "
            "AND indexname IN ('inventory_sort_priority','inventory_priority_status') ORDER BY indexname"
        ).fetchall()
        self.assertEqual(len(indexes), 2)
        self.assertIn("COALESCE", indexes[1][1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
