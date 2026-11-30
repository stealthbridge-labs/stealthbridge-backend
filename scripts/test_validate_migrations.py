import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from validate_migrations import validate_sources  # noqa: E402

FILES = [(p.name, p.read_text()) for p in sorted((ROOT / "migrations").glob("*.sql"))]
SERVER = (ROOT / "src/server.rs").read_text()


def replace(rows, prefix, extra):
    rows = copy.deepcopy(rows)
    i = next(i for i, (name, _) in enumerate(rows) if name.startswith(prefix))
    rows[i] = (rows[i][0], rows[i][1] + extra)
    return rows


class MigrationSafetyTests(unittest.TestCase):
    def test_current_set_passes_and_counts_every_file(self):
        self.assertEqual(validate_sources(FILES, SERVER), len(FILES))

    def test_hand_written_readiness_list_is_rejected(self):
        # Regression (audit 2026-11-30): readiness required 12 of 22 migrations.
        legacy = SERVER + "\nconst REQUIRED_SCHEMA_VERSIONS: [i64; 12] = [];\n"
        with self.assertRaisesRegex(ValueError, "hand-maintain"):
            validate_sources(FILES, legacy)

    def test_readiness_must_derive_from_embedded_migrations(self):
        with self.assertRaisesRegex(ValueError, "derive required versions"):
            validate_sources(FILES, SERVER.replace("fn required_schema_versions", "fn other"))

    def test_unreviewed_drop_grant_or_update_is_rejected(self):
        for injected in ["DROP TABLE organizations;", "GRANT ALL ON organizations TO public;",
                         "UPDATE organizations SET status='active';"]:
            with self.assertRaisesRegex(ValueError, "destructive"):
                validate_sources(replace(FILES, "202610130002", "\n" + injected + "\n"), SERVER)

    def test_reviewed_drop_cannot_touch_kept_or_unlisted_tables(self):
        for injected, reason in [("DROP TABLE IF EXISTS organizations;", "unlisted"),
                                 ("DROP TABLE IF EXISTS account_beneficiaries;", "unlisted"),
                                 ("DELETE FROM corridors;", "may only DROP TABLE IF EXISTS")]:
            with self.assertRaisesRegex(ValueError, reason):
                validate_sources(replace(FILES, "202612020001", "\n" + injected + "\n"), SERVER)

    def test_missing_readiness_relation_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "missing organization_invitations"):
            validate_sources(FILES, SERVER.replace("to_regclass('organization_invitations')", "TRUE"))

    def test_unsorted_or_duplicate_files_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unique and sorted"):
            validate_sources(FILES + [FILES[0]], SERVER)


if __name__ == "__main__":
    unittest.main()
