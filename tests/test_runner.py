import importlib.util
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


RUNNER_PATH = Path(__file__).resolve().parents[1] / "scripts/run_cve_report.py"
SPEC = importlib.util.spec_from_file_location("run_cve_report", RUNNER_PATH)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class RunnerTests(unittest.TestCase):
    def test_merge_appends_only_missing_asset_package_versions(self):
        existing = {"generated_at": "old", "software": [
            {"asset_id": "a", "name": "PHP", "version": "8.3.35"},
        ], "assets": [{"asset_id": "a", "hostname": "php-vm"}]}
        incoming = {"generated_at": "new", "software": [
            {"asset_id": "a", "name": "php", "version": "8.3.35"},
            {"asset_id": "b", "name": "nginx", "version": "1.24.0"},
        ], "assets": [{"asset_id": "a", "hostname": "php-vm"},
                    {"asset_id": "b", "hostname": "web-vm"}]}
        merged, added = runner._merge_cve_exports(existing, incoming)
        self.assertEqual(added, 1)
        self.assertEqual(len(merged["software"]), 2)
        self.assertEqual({asset["hostname"] for asset in merged["assets"]}, {"php-vm", "web-vm"})

    def test_fresh_vm_archive_is_decrypted_imported_and_merged(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "software-inventory-collector"
            vm_root = Path(temporary) / "vm-collector"
            archive_dir = vm_root / "vm-collection-archives"
            archive_dir.mkdir(parents=True)
            identity = Path(temporary) / "age.key"
            identity.write_text("fake key path; test only")
            identity.chmod(0o600)
            archive = archive_dir / "snapshot.tar.gz.age"
            archive.write_bytes(b"test encrypted archive")
            old_time = archive.stat().st_mtime + 10
            os.utime(archive, (old_time, old_time))
            requested = root / "out/cve-matching.json"
            requested.parent.mkdir(parents=True)
            requested.write_text(json.dumps({"software": [
                {"asset_id": "old", "name": "PHP", "version": "8.2"}
            ]}))
            os.utime(requested, (old_time - 10, old_time - 10))
            security = vm_root / "config/security.json"
            security.parent.mkdir()
            security.write_text(json.dumps({"archive": {"identity_file": str(identity)}}))

            inventory = json.dumps({"hosts": [], "entities": {}}).encode()
            tar_buffer = io.BytesIO()
            with tarfile.open(fileobj=tar_buffer, mode="w:gz") as bundle:
                member = tarfile.TarInfo("run/inventory.json")
                member.size = len(inventory)
                bundle.addfile(member, io.BytesIO(inventory))
            tar_bytes = tar_buffer.getvalue()

            def run_side_effect(command, **kwargs):
                if command[0] == "age":
                    kwargs["stdout"].write(tar_bytes)
                    return SimpleNamespace(returncode=0, stderr=b"")
                fresh_path = Path(command[command.index("--cve-output") + 1])
                fresh_path.write_text(json.dumps({"generated_at": "fresh", "software": [
                    {"asset_id": "new", "name": "nginx", "version": "1.24"}
                ], "assets": [{"asset_id": "new", "hostname": "web-vm"}]}))
                return SimpleNamespace(returncode=0, stderr=b"")

            with patch.object(runner, "ROOT", root), patch.object(runner.shutil, "which", return_value="/usr/bin/age"), \
                    patch.dict(os.environ, {"VM_COLLECTOR_AGE_IDENTITY": str(identity)}), \
                    patch.object(runner.subprocess, "run", side_effect=run_side_effect):
                result = runner._refresh_from_latest_vm_archive(requested, Path("software-inventory"))

            self.assertEqual(result, requested)
            merged = json.loads(requested.read_text())
            self.assertEqual({item["name"] for item in merged["software"]}, {"PHP", "nginx"})
            self.assertEqual(merged["latest_vm_snapshot"], archive.name)


if __name__ == "__main__":
    unittest.main()
