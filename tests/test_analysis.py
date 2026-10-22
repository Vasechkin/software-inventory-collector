import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from software_inventory.analysis import _validate, analyze


class Response:
    def __init__(self, value):
        self.value = value

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def read(self):
        return json.dumps({"response": json.dumps(self.value)}).encode()


class AnalysisTests(unittest.TestCase):
    def test_model_cannot_claim_not_affected(self):
        with self.assertRaises(ValueError):
            _validate({"results": [{"asset_id": "a", "cve_id": "CVE-1", "status": "NOT_AFFECTED",
                                     "rationale": "no", "evidence": ["x"]}]}, {("a", "CVE-1")})

    @patch("software_inventory.analysis.urllib.request.urlopen")
    def test_batches_and_deterministic_version_status(self, urlopen):
        urlopen.return_value = Response({"results": [{"asset_id": "a", "cve_id": "CVE-2", "status": "UNKNOWN",
                                                         "rationale": "insufficient", "evidence": []}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "inventory.json").write_text(json.dumps({"software": [
                {"asset_id": "a", "name": "pkg", "version": "1.0.0", "evidence": [{"source": "test"}]}
            ]}))
            (root / "cves.json").write_text(json.dumps({"cves": [
                {"id": "CVE-1", "introduced": "1.0", "fixed": "2.0"},
                {"id": "CVE-2", "description": "test"}
            ]}))
            output = root / "result.json"
            code = analyze(root / "inventory.json", root / "cves.json", output)
            result = json.loads(output.read_text())
        self.assertEqual(code, 0)
        self.assertEqual(len(urlopen.call_args_list), 1)
        self.assertEqual({row["cve_id"]: row["status"] for row in result["results"]},
                         {"CVE-1": "AFFECTED", "CVE-2": "UNKNOWN"})

    @patch("software_inventory.analysis.urllib.request.urlopen")
    def test_invalid_model_output_becomes_unknown(self, urlopen):
        urlopen.return_value = Response({"results": [{"asset_id": "a", "cve_id": "CVE-1", "status": "NOT_AFFECTED",
                                                         "rationale": "guess", "evidence": []}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "inventory.json").write_text(json.dumps({"software": [{"asset_id": "a", "name": "pkg", "version": "1"}]}))
            (root / "cves.json").write_text(json.dumps({"cves": [{"id": "CVE-1"}]}))
            output = root / "result.json"
            code = analyze(root / "inventory.json", root / "cves.json", output, retries=0)
            result = json.loads(output.read_text())
        self.assertEqual(code, 1)
        self.assertEqual(result["results"][0]["status"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
