import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from software_inventory.core import cve_export, normalize
from software_inventory.teleport import collect, load_targets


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
        exported = cve_export(result)
        self.assertEqual(len(exported["software"]), 1)
        self.assertEqual(exported["assets"][0]["hostname"], "app")

    def test_imports_vm_collector_installed_packages(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "inventory.json"
            source.write_text(json.dumps({
                "generated": "2026-10-20T10:00:00+00:00",
                "hosts": [{"host": "app-01", "success": True}],
                "entities": {"installed_packages": [{"collector_host": "app-01", "items": [
                    "openssl\t3.0.2-0ubuntu1", "nginx\t1.24.0"
                ]}]},
            }))
            result = normalize([source])
        self.assertEqual({(item["name"], item["version"]) for item in result["software"]},
                         {("openssl", "3.0.2-0ubuntu1"), ("nginx", "1.24.0")})
        self.assertEqual(cve_export(result)["assets"][0]["hostname"], "app-01")

    def test_targets_reject_unknown_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "targets.csv"
            source.write_text("host,profile,enabled\nhost,arbitrary,true\n")
            with self.assertRaises(ValueError):
                load_targets(source)

    def test_targets_keep_teleport_proxy_and_remote_login(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "targets.csv"
            source.write_text("host,profile,enabled,proxy,login\nnode.example,linux,true,proxy.example,teleport-user\n")
            targets = load_targets(source)
        self.assertEqual(targets[0]["proxy"], "proxy.example")
        self.assertEqual(targets[0]["login"], "teleport-user")

    @patch("software_inventory.teleport.subprocess.run")
    @patch("software_inventory.teleport.shutil.which", return_value="/usr/bin/tsh")
    def test_collect_passes_proxy_and_remote_login_to_tsh(self, which, run):
        run.return_value.returncode = 0
        run.return_value.stdout = "pkg\t1.0\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            targets = root / "targets.csv"
            targets.write_text("host,profile,enabled,proxy,login\nnode.example,linux,true,proxy.example,teleport-user\n")
            collect(targets, root / "output")
        arguments = run.call_args.args[0]
        self.assertIn("--proxy=proxy.example", arguments)
        self.assertIn("--login=teleport-user", arguments)
        self.assertIn("node.example", arguments)


if __name__ == "__main__":
    unittest.main()
