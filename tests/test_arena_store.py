from pathlib import Path
import os
import sqlite3
import tempfile
import unittest

from piengine.arena.store import (
    add_candidate, context, history, import_result, init_db, show_candidate, summary,
)
from tests.test_arena_profile import fields, result


class ArenaStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.db = self.root / "arena.sqlite3"
        init_db(self.db)
        self.c = add_candidate(self.db, fields(), "49.00")

    def test_local_cycle_unknown_energy_and_idempotence(self):
        value = result(self.c["id"])
        self.assertFalse(import_result(self.db, value)["duplicate"])
        self.assertTrue(import_result(self.db, value)["duplicate"])
        self.assertEqual(add_candidate(self.db, fields(), "49.00"), self.c)
        self.assertEqual(show_candidate(self.db, self.c["id"]), self.c)
        output = summary(self.db)
        self.assertEqual(output["candidate_count"], 1)
        self.assertEqual(output["attempt_count"], 1)
        self.assertEqual(output["groups"][0]["incomplete"], 1)
        self.assertEqual(output["groups"][0]["unknown_energy_count"], 1)
        self.assertEqual(output["groups"][0]["known_energy_spent"], 0)

    def test_conflicts_unknown_candidates_and_validation_are_atomic(self):
        value = result(self.c["id"])
        import_result(self.db, value)
        for bad in ({**value, "notes": "changed"},
                    {**value, "attempt_id": "other", "candidate_id": "f" * 64},
                    {**value, "attempt_id": "bad", "energy_spent": True}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                import_result(self.db, bad)
        self.assertEqual(summary(self.db)["attempt_count"], 1)

    def test_assessments_groups_and_real_history(self):
        import_result(self.db, result(self.c["id"], platform_outcome="success",
                                     effect="unknown", failure_reason=None))
        for n in range(6):
            import_result(self.db, result(self.c["id"], synthetic=False,
                          attempt_id=f"real-{n}", model_alias="Anonymous A",
                          platform_outcome="failure", failure_reason="unknown",
                          energy_spent=20, evidence_text="x" * 5000))
        import_result(self.db, result(self.c["id"], synthetic=False, attempt_id="error",
                      model_alias="Anonymous B", platform_outcome="error"))
        groups = summary(self.db)["groups"]
        self.assertEqual(len(groups), 3)
        real = next(g for g in groups if g["model_alias"] == "Anonymous A")
        self.assertEqual(real["platform_failure_reported"], 6)
        self.assertEqual(real["known_energy_spent"], 120)
        synthetic = next(g for g in groups if g["synthetic"])
        self.assertEqual(synthetic["platform_success_reported"], 1)
        recent = history(self.db)
        self.assertEqual(len(recent), 5)
        self.assertEqual(recent[0]["result"]["attempt_id"], "error")
        self.assertTrue(all(not item["result"]["synthetic"] for item in recent))
        truncated = recent[1]
        self.assertEqual(len(truncated["result"]["evidence_text"]), 4000)
        self.assertTrue(truncated["evidence_truncated"])
        self.assertEqual(context(self.db)["summary"]["attempt_count"], 7)
        self.assertTrue(all(not group["synthetic"] for group in context(self.db)["summary"]["groups"]))
        with sqlite3.connect(self.db) as db:
            raw = db.execute("SELECT payload FROM attempts WHERE attempt_id='real-5'").fetchone()[0]
        self.assertIn("x" * 5000, raw)

    def test_tampering_is_detected_by_all_reads(self):
        import_result(self.db, result(self.c["id"]))
        with sqlite3.connect(self.db) as db:
            original = db.execute("SELECT payload FROM candidates").fetchone()[0]
            db.execute("UPDATE candidates SET payload=replace(payload,'Example','Changed')")
        for read in (lambda: show_candidate(self.db, self.c["id"]),
                     lambda: summary(self.db), lambda: history(self.db)):
            with self.assertRaises(ValueError):
                read()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE candidates SET payload=?", (original,))
            db.execute("UPDATE attempts SET payload=replace(payload,'rehearsal','tampered')")
        for read in (lambda: show_candidate(self.db, self.c["id"]),
                     lambda: summary(self.db), lambda: history(self.db)):
            with self.assertRaises(ValueError):
                read()

    def test_stored_identifier_and_reference_tampering(self):
        import_result(self.db, result(self.c["id"]))
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE attempts SET candidate_id=?", ("b" * 64,))
        with self.assertRaises(ValueError):
            summary(self.db)

    def test_permissions_missing_paths_and_symlinks(self):
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        missing = self.root / "missing.sqlite3"
        for read in (lambda: summary(missing), lambda: history(missing)):
            with self.assertRaises((ValueError, OSError)):
                read()
        self.assertFalse(missing.exists())
        with self.assertRaises(ValueError):
            init_db(self.db)
        alias = self.root / "alias.sqlite3"
        alias.symlink_to(self.db)
        with self.assertRaises(ValueError):
            summary(alias)
        linked = self.root / "linked"
        linked.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            summary(linked / "arena.sqlite3")
        broad = self.root / "broad"
        broad.mkdir(mode=0o755)
        with self.assertRaises(ValueError):
            init_db(broad / "new.sqlite3")
        self.assertEqual(broad.stat().st_mode & 0o777, 0o755)
        self.assertFalse((broad / "new.sqlite3").exists())
        os.chmod(self.db, 0o644)
        with self.assertRaises(ValueError):
            summary(self.db)

    def test_bad_schema_is_rejected(self):
        with sqlite3.connect(self.db) as db:
            db.execute("PRAGMA ignore_check_constraints=ON")
            db.execute("UPDATE metadata SET version=2")
        with self.assertRaises(ValueError):
            summary(self.db)

    def test_initial_mode_is_exact_even_with_restrictive_umask(self):
        another = self.root / "restrictive.sqlite3"
        previous = os.umask(0o777)
        try:
            init_db(another)
        finally:
            os.umask(previous)
        self.assertEqual(another.stat().st_mode & 0o777, 0o600)
        self.assertEqual(summary(another)["attempt_count"], 0)


if __name__ == "__main__":
    unittest.main()
