#!/usr/bin/env python3
"""Unit tests for FDBase Registry build_index.py validator, builder & Ed25519 signing."""

from __future__ import annotations

import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import build_index

REPO_ROOT = Path(__file__).resolve().parent.parent


class BuildIndexTest(unittest.TestCase):
    def test_real_repo_entries_validate_and_are_deterministic(self) -> None:
        doc1 = build_index.build_index_document(REPO_ROOT)
        doc2 = build_index.build_index_document(REPO_ROOT)
        b1 = build_index.serialize_index(doc1)
        b2 = build_index.serialize_index(doc2)
        self.assertEqual(b1, b2)
        self.assertEqual(doc1["schemaVersion"], build_index.INDEX_SCHEMA_VERSION)
        self.assertGreaterEqual(doc1["counts"]["plugins"], 11)
        self.assertGreaterEqual(doc1["counts"]["templates"], 3)
        self.assertGreaterEqual(doc1["counts"]["themes"], 3)
        self.assertEqual(
            doc1["counts"]["total"],
            doc1["counts"]["plugins"] + doc1["counts"]["templates"] + doc1["counts"]["themes"],
        )

    def test_rejects_duplicate_slug_across_species(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for d in ("plugins", "templates", "themes"):
                (root / "entries" / d).mkdir(parents=True)
            plugin_src = json.loads((REPO_ROOT / "entries/plugins/channel-slack.json").read_text("utf-8"))
            tmpl_src = json.loads((REPO_ROOT / "entries/templates/trade-quote-starter.json").read_text("utf-8"))
            tmpl_src["slug"] = "channel-slack"
            (root / "entries/plugins/channel-slack.json").write_text(json.dumps(plugin_src), "utf-8")
            (root / "entries/templates/channel-slack.json").write_text(json.dumps(tmpl_src), "utf-8")

            with self.assertRaises(build_index.ValidationError) as ctx:
                build_index.load_and_validate_entries(root / "entries")
            self.assertTrue(any("duplicate slug" in e for e in ctx.exception.errors))

    def test_rejects_template_with_executable_code_or_script_injection(self) -> None:
        tmpl = json.loads((REPO_ROOT / "entries/templates/trade-quote-starter.json").read_text("utf-8"))
        bad = copy.deepcopy(tmpl)
        bad["tier"] = "tier2"
        bad["description"]["en"] = "Contains <script>alert(1)</script>"
        bad["artifacts"]["oci"] = {"image": "ghcr.io/fdbase/evil:latest", "digest": None}
        errs = build_index.validate_entry(bad, "template", bad["slug"], "entries/templates/trade-quote-starter.json")
        self.assertTrue(any("tier 'tier2' invalid" in e for e in errs))
        self.assertTrue(any("zero-code template must not declare 'oci'" in e for e in errs))
        self.assertTrue(any("forbidden executable/script pattern" in e for e in errs))

    def test_rejects_theme_with_javascript_or_secret(self) -> None:
        theme = json.loads((REPO_ROOT / "entries/themes/tone-light.json").read_text("utf-8"))
        bad = copy.deepcopy(theme)
        bad["description"]["en"] = "javascript:alert(1) with sk-live-1234567890abcdefghij"
        errs = build_index.validate_entry(bad, "theme", bad["slug"], "entries/themes/tone-light.json")
        self.assertTrue(any("forbidden executable/script pattern" in e for e in errs))
        self.assertTrue(any("forbidden secret" in e for e in errs))

    def test_rejects_published_tier2_plugin_without_sha256_or_missing_arch(self) -> None:
        plugin = json.loads((REPO_ROOT / "entries/plugins/channel-slack.json").read_text("utf-8"))
        bad = copy.deepcopy(plugin)
        bad["status"] = "published"
        del bad["artifacts"]["fdbpkg"]["darwin-arm64"]
        bad["artifacts"]["fdbpkg"]["linux-amd64"]["sha256"] = None
        errs = build_index.validate_entry(bad, "plugin", bad["slug"], "entries/plugins/channel-slack.json")
        self.assertTrue(any("darwin-arm64" in e for e in errs))
        self.assertTrue(any("published asset requires 64-hex sha256" in e for e in errs))

    def test_rejects_http_non_tls_url(self) -> None:
        plugin = json.loads((REPO_ROOT / "entries/plugins/channel-slack.json").read_text("utf-8"))
        bad = copy.deepcopy(plugin)
        bad["repository"] = "http://github.com/fdbase/plugins"
        errs = build_index.validate_entry(bad, "plugin", bad["slug"], "entries/plugins/channel-slack.json")
        self.assertTrue(any("must be an https:// URL" in e for e in errs))

    def test_ed25519_sign_verify_and_tamper_detection_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            priv_path = Path(td) / "ephemeral-priv.pem"
            pub_path = Path(td) / "ephemeral-pub.pem"
            out_index = Path(td) / "index.json"
            out_sig = Path(td) / "index.json.sig"

            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv_path)], check=True)
            subprocess.run(["openssl", "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)], check=True)

            rc = build_index.main(
                [
                    "--repo-root",
                    str(REPO_ROOT),
                    "--check",
                    "--out",
                    str(out_index),
                    "--sign-out",
                    str(out_sig),
                    "--private-key",
                    str(priv_path),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_index.is_file())
            self.assertTrue(out_sig.is_file())

            # Verify valid payload succeeds
            rc_ok = build_index.main(
                [
                    "--verify",
                    str(out_index),
                    "--signature",
                    str(out_sig),
                    "--public-key",
                    str(pub_path),
                ]
            )
            self.assertEqual(rc_ok, 0)

            # Tampered payload MUST fail verification
            tampered = out_index.read_bytes().replace(b"channel-slack", b"channel-evil!")
            out_index.write_bytes(tampered)
            self.assertFalse(
                build_index.verify_bytes_ed25519(
                    tampered,
                    out_sig.read_text("utf-8"),
                    pub_path.read_text("utf-8"),
                )
            )


if __name__ == "__main__":
    unittest.main()
