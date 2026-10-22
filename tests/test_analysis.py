import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from software_inventory.analysis import _decode_json_object, _relevant_software, _validate, analyze
from software_inventory.report import render_markdown, write_markdown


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
    def test_decode_json_object_with_model_preamble(self):
        value = _decode_json_object('Schema: {"results": []}. Final: {"results": [1]}')
        self.assertEqual(value, {"results": [1]})

    def test_model_cannot_claim_not_affected(self):
        with self.assertRaises(ValueError):
            _validate({"results": [{"asset_id": "a", "cve_id": "CVE-1", "status": "NOT_AFFECTED",
                                     "rationale": "no", "evidence": ["x"]}]}, {("a", "CVE-1")})

    def test_validate_ignores_non_schema_extras_and_normalizes_status(self):
        result = _validate({"results": [{"asset_id": "a", "cve_id": "CVE-1", "status": "unknown",
                                          "rationale": "not enough evidence", "evidence": [], "extra": "ignored"}],
                            "thinking": "ignored"}, {("a", "CVE-1")})
        self.assertEqual(result[0]["status"], "UNKNOWN")
        self.assertNotIn("extra", result[0])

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
            progress = io.StringIO()
            with redirect_stderr(progress):
                code = analyze(root / "inventory.json", root / "cves.json", output)
            result = json.loads(output.read_text())
        self.assertEqual(code, 0)
        self.assertEqual(len(urlopen.call_args_list), 1)
        self.assertEqual({row["cve_id"]: row["status"] for row in result["results"]},
                         {"CVE-1": "AFFECTED", "CVE-2": "UNKNOWN"})
        self.assertEqual(result["results"][0]["software"], [{"name": "pkg", "version": "1.0.0", "vendor": None}])
        self.assertIn("[CVE] Прогресс", progress.getvalue())
        self.assertIn("[Ollama] Запрос завершён", progress.getvalue())

    @patch("software_inventory.analysis.urllib.request.urlopen")
    def test_irrelevant_software_does_not_overflow_context(self, urlopen):
        urlopen.return_value = Response({"results": [{"asset_id": "a", "cve_id": "CVE-1", "status": "UNKNOWN",
                                                        "rationale": "insufficient", "evidence": []}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            software = [{"asset_id": "a", "name": f"unrelated-package-{index}", "version": "1.0.0"}
                        for index in range(500)]
            software.append({"asset_id": "a", "name": "PHP", "version": "8.3.35"})
            (root / "inventory.json").write_text(json.dumps({"software": software}))
            (root / "cves.json").write_text(json.dumps({"cves": [{"id": "CVE-1", "vendor": "PHP",
                                                                        "product": "PHP", "description": "PHP issue"}]}))
            output = root / "result.json"
            code = analyze(root / "inventory.json", root / "cves.json", output, max_context_chars=2000)
            result = json.loads(output.read_text())
        self.assertEqual(code, 0)
        self.assertEqual(len(urlopen.call_args_list), 1)
        sent_prompt = json.loads(urlopen.call_args.args[0].data)["prompt"]
        self.assertIn("PHP", sent_prompt)
        self.assertNotIn("unrelated-package-", sent_prompt)
        self.assertEqual(result["results"][0]["status"], "UNKNOWN")

    @patch("software_inventory.analysis.urllib.request.urlopen")
    def test_no_product_match_skips_model_and_returns_unknown(self, urlopen):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "inventory.json").write_text(json.dumps({"software": [
                {"asset_id": "a", "name": "unrelated-product", "version": "1.0"}
            ]}))
            (root / "cves.json").write_text(json.dumps({"cves": [
                {"id": "CVE-1", "vendor": "ExampleVendor", "product": "ExampleProduct"}
            ]}))
            output = root / "result.json"
            code = analyze(root / "inventory.json", root / "cves.json", output)
            result = json.loads(output.read_text())
        self.assertEqual(code, 0)
        urlopen.assert_not_called()
        self.assertEqual(result["results"][0]["status"], "UNKNOWN")

    @patch("software_inventory.analysis.urllib.request.urlopen")
    def test_analysis_resolves_vm_name_from_sibling_inventory(self, urlopen):
        urlopen.return_value = Response({"results": [{"asset_id": "asset-hash", "cve_id": "CVE-1",
                                                        "status": "UNKNOWN", "rationale": "verify", "evidence": []}]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "cve-matching.json").write_text(json.dumps({"software": [
                {"asset_id": "asset-hash", "name": "PHP", "version": "8.3.35"}
            ]}))
            (root / "inventory.json").write_text(json.dumps({"assets": [
                {"asset_id": "asset-hash", "hostname": "php-vm-01"}
            ]}))
            (root / "cves.json").write_text(json.dumps({"cves": [{"id": "CVE-1", "product": "PHP"}]}))
            output = root / "result.json"
            analyze(root / "cve-matching.json", root / "cves.json", output)
            result = json.loads(output.read_text())
        self.assertEqual(result["results"][0]["asset_name"], "php-vm-01")

    def test_product_match_requires_exact_specific_token(self):
        rows = [
            {"asset_id": "a", "name": "Complex Server Pro"},
            {"asset_id": "a", "name": "Plex Media Server"},
        ]
        self.assertEqual(_relevant_software(rows, [{"vendor": "Plex", "product": "Plex Media Server"}]), [rows[1]])

    def test_product_matching_normalizes_punctuation_and_known_aliases(self):
        rows = [
            {"asset_id": "a", "name": "nodejs 22.1.0", "vendor": "OpenJS"},
            {"asset_id": "a", "name": "PHP8.3-fpm"},
            {"asset_id": "a", "name": "unrelated"},
        ]
        cves = [
            {"vendor": "OpenJS Foundation", "product": "Node.js"},
            {"vendor": "PHP", "product": "PHP"},
        ]
        self.assertEqual(_relevant_software(rows, cves), rows[:2])

    def test_product_matching_does_not_match_vendor_alone_or_conflicting_vendor(self):
        rows = [
            {"asset_id": "a", "name": "Oracle Database", "vendor": "Oracle"},
            {"asset_id": "a", "name": "Example Product", "vendor": "Different Vendor"},
        ]
        cve = {"vendor": "Oracle", "product": "Oracle Access Manager"}
        self.assertEqual(_relevant_software(rows, [cve]), [])

    def test_product_alias_matches_abbreviated_identifier(self):
        row = {"asset_id": "a", "name": "oam-server"}
        self.assertEqual(_relevant_software([row], [{"vendor": "Oracle", "product": "Oracle Access Manager"}]), [row])

    def test_markdown_report_summarizes_statuses_and_is_private(self):
        data = {"model": "qwen3:30b", "results": [
            {"asset_id": "asset-1", "asset_name": "web-vm", "cve_id": "CVE-1", "status": "AFFECTED",
             "cve_product": "PHP", "fixed_version": "8.3.36",
             "software": [{"name": "PHP CLI", "version": "8.3.35", "vendor": "PHP Group"}],
             "rationale": "possible match", "evidence": ["PHP 8.3"]},
            {"asset_id": "asset-2", "asset_name": "proxy-vm", "cve_id": "CVE-1", "status": "UNKNOWN",
             "software": [{"name": "nginx", "version": "1.24.0"}],
             "rationale": "needs verification", "evidence": []},
        ], "errors": []}
        markdown = render_markdown(data)
        self.assertIn("`AFFECTED` — 1", markdown)
        self.assertIn("`UNKNOWN` — 1", markdown)
        self.assertIn("CVE-1", markdown)
        self.assertIn("PHP CLI", markdown)
        self.assertIn("`8.3.35`", markdown)
        self.assertIn("`8.3.36`", markdown)
        self.assertIn("ВМ **web-vm**", markdown)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.md"
            write_markdown(data, path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_markdown_uses_vm_name_and_omits_unmatched_pairs(self):
        markdown = render_markdown({"results": [
            {"asset_id": "hash-1", "asset_name": "payments-vm", "cve_id": "CVE-1", "status": "UNKNOWN",
             "software": [{"name": "OpenSSL", "version": "3.0.2"}], "rationale": "verify"},
            {"asset_id": "hash-2", "cve_id": "CVE-2", "status": "UNKNOWN", "software": [],
             "rationale": "not matched"},
        ]})
        self.assertIn("ВМ **payments-vm**", markdown)
        self.assertIn("**OpenSSL** `3.0.2`", markdown)
        self.assertNotIn("hash-1", markdown)
        self.assertNotIn("hash-2", markdown)
        self.assertNotIn("не сопоставлено", markdown)

    def test_markdown_groups_cves_by_vm_and_shows_installed_and_fixed_versions(self):
        markdown = render_markdown({"results": [
            {"asset_id": "vm-1", "asset_name": "php-vm", "cve_id": "CVE-2026-109618",
             "status": "AFFECTED", "cve_product": "PHP", "fixed_version": "8.3.36",
             "software": [{"name": "PHP CLI", "version": "8.3.35"}]},
            {"asset_id": "vm-1", "asset_name": "php-vm", "cve_id": "CVE-2026-109619",
             "status": "AFFECTED", "cve_product": "PHP", "fixed_version": "8.3.36",
             "software": [{"name": "PHP CLI", "version": "8.3.35"}]},
        ]})
        self.assertEqual(markdown.count("### ВМ **php-vm**"), 1)
        self.assertIn("CVE-2026-109618", markdown)
        self.assertIn("CVE-2026-109619", markdown)
        self.assertIn("установлено **PHP CLI** `8.3.35`", markdown)
        self.assertIn("минимальная исправленная версия: `8.3.36`", markdown)
        self.assertEqual(markdown.count("минимальная исправленная версия: `8.3.36`"), 1)
        self.assertIn("`CVE-2026-109618`, `CVE-2026-109619`", markdown)

    @patch("software_inventory.analysis.urllib.request.urlopen")
    def test_juniper_cve_is_not_reported_without_juniper_inventory(self, urlopen):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "inventory.json").write_text(json.dumps({"software": [
                {"asset_id": "app", "name": "nginx", "version": "1.24.0"}
            ], "assets": [{"asset_id": "app", "hostname": "app-vm"}]}))
            (root / "cves.json").write_text(json.dumps({"cves": [
                {"id": "CVE-JUNIPER", "vendor": "Juniper Networks", "product": "Junos OS"}
            ]}))
            output = root / "result.json"
            analyze(root / "inventory.json", root / "cves.json", output)
            result = json.loads(output.read_text())
        urlopen.assert_not_called()
        markdown = render_markdown(result)
        self.assertNotIn("CVE-JUNIPER", markdown)

    def test_generic_os_package_does_not_match_junos_os(self):
        rows = [{"asset_id": "app", "name": "os-prober", "version": "1.79"}]
        self.assertEqual(_relevant_software(rows, [
            {"vendor": "Juniper Networks", "product": "Junos OS MX Series"}
        ]), [])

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
