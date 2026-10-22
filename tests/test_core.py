import json
import tempfile
import unittest
from pathlib import Path

from software_inventory.core import cve_export, normalize
from software_inventory.teleport import load_targets


class InventoryTests(unittest.TestCase):
    def test_import_packages_with_evidence_and_no_guessed_identifiers(self):
        with tempfile.TemporaryDirectory() as directory:
            source_dir = Path(directory) / "vm-collector"
            source_dir.mkdir()
            source = source_dir / "inventory.json"
            source.write_text(json.dumps({"generated": "2026-10-20T10:00:00+00:00", "hosts": [{"host": "app", "success": True}], "entities": {"installed_packages": [{"collector_host": "app", "items": ["openssl\t3.0.2", "openssl\t3.0.2"]}]}}))
            result = normalize([source])
        self.assertEqual(len(result["software"]), 1)
        self.assertIsNone(result["software"][0]["purl"])
        self.assertIsNone(result["software"][0]["cpe"])
        self.assertEqual(len(result["software"][0]["evidence"]), 1)
        self.assertEqual(len(cve_export(result)["software"]), 1)

    def test_targets_reject_unknown_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "targets.csv"
            source.write_text("host,profile,enabled\nhost,arbitrary,true\n")
            with self.assertRaises(ValueError):
                load_targets(source)


if __name__ == "__main__":
    unittest.main()
