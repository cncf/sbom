import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch


UTIL = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cbom = load("cbom", UTIL / "generate-cbom.py")
summary = load("cbom_summary", UTIL / "cbom/summary.py")
shell = load("shell_cbom", UTIL / "cbom/shell-cbom.py")


def document():
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": "temporary", "bom-ref": "root"}},
        "components": [{
            "type": "cryptographic-asset", "bom-ref": "sha", "name": "SHA-256",
            "cryptoProperties": {"assetType": "algorithm", "oid": "2.16.840.1.101.3.4.2.1",
                                 "algorithmProperties": {"primitive": "hash"}},
            "evidence": {"occurrences": [{"location": "src/main.go", "line": 7}]},
        }],
        "dependencies": [{"ref": "root", "dependsOn": ["sha"]}, {"ref": "sha", "dependsOn": []}],
    }


class CoverageTests(unittest.TestCase):
    def test_shell_parser_failures_and_timeouts_are_not_parse_errors(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "main.sh").write_text("echo hello\n")
            for response in (Mock(returncode=1, stderr=b"internal parser error", stdout=b""),
                             Mock(returncode=2, stderr=b"1:1: internal failure", stdout=b"")):
                with patch.object(shell, "ROOT", root), patch.object(shell.subprocess, "run", return_value=response):
                    with self.assertRaisesRegex(RuntimeError, "shell: parser failed"):
                        shell.main()
            with patch.object(shell, "ROOT", root), patch.object(
                    shell.subprocess, "run", side_effect=subprocess.TimeoutExpired("shfmt", 30)):
                with self.assertRaises(subprocess.TimeoutExpired):
                    shell.main()

    def test_every_registered_source_extension_is_discovered(self):
        for extension, language in cbom.EXTENSIONS.items():
            with self.subTest(extension=extension), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                (root / ("source" + extension)).touch()
                self.assertEqual(cbom.inventory(root), [language])

    def test_inventory_recurses_modules_and_excludes_tests_symlinks_vendor(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in ("module/a.go", "other/b.go", "web/a.ts", "src/a.py", "src/b.java",
                         "native/a.rs", "tests/a.rb", "vendor/a.cpp", "a_test.go"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            (root / "link.rb").symlink_to(root / "module/a.go")
            self.assertEqual(cbom.inventory(root), ["go", "java", "python", "rust", "typescript"])
            (root / ".cdxgenrc").write_text('{"installDeps":true}')
            (root / "package.json").write_text("{}")
            # Stage outside the source tree, just as the runner does.
            with tempfile.TemporaryDirectory() as destination:
                cbom.stage_source(root, Path(destination))
                self.assertEqual(cbom.inventory(Path(destination)), cbom.inventory(root))
                self.assertTrue(Path(destination, "package.json").is_file())
                self.assertFalse(Path(destination, ".cdxgenrc").exists())
                self.assertFalse(Path(destination, "link.rb").exists())

    def test_merge_namespaces_graph_and_retains_crypto_evidence(self):
        one = document()
        original = copy.deepcopy(one)
        bom = cbom.merge([("go", one), ("java", document())], "org", "repo", "v1.0", "a" * 40,
                         "Project", ["go", "java", "rust"])
        self.assertEqual(one, original)
        self.assertEqual([c["bom-ref"] for c in bom["components"]], ["go:sha", "java:sha"])
        self.assertEqual(bom["components"][0]["cryptoProperties"],
                         one["components"][0]["cryptoProperties"])
        self.assertEqual(bom["components"][0]["evidence"], one["components"][0]["evidence"])
        root = next(d for d in bom["dependencies"] if d["ref"] == "repository")
        self.assertEqual(root["dependsOn"], ["go:sha", "java:sha"])
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(properties["cncf:cbom:coverage"], "partial")
        self.assertEqual(json.loads(properties["cncf:cbom:unsupportedLanguages"]), ["rust"])
        self.assertEqual(bom["metadata"]["component"]["version"], "v1.0")
        self.assertEqual(properties["cncf:cbom:commit"], "a" * 40)

    def test_shell_unresolved_commands_preserve_partial_coverage_and_provenance(self):
        source = document()
        source["metadata"]["properties"] = [
            {"name": "cncf:cbom:shellUnresolvedCommands", "value": "2"},
            {"name": "cncf:cbom:shellUnresolvedCategories", "value": '{"source": 2}'},
            {"name": "cncf:cbom:shellFileCounts", "value": '{"scanned": 1, "parse-error": 0}'},
        ]
        bom = cbom.merge([("shell", source)], "org", "repo", "v1", "a" * 40, "", ["shell"])
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(properties["cncf:cbom:coverage"], "partial")
        self.assertEqual(properties["cncf:cbom:shellUnresolvedCommands"], "2")
        self.assertEqual(json.loads(properties["cncf:cbom:shellUnresolvedCategories"]), {"source": 2})
        self.assertEqual({tool["name"] for tool in bom["metadata"]["tools"]["components"]},
                         {"cncf-shell-cbom", "shfmt"})

    def test_shell_parse_gaps_force_partial_and_validate_counts(self):
        source = document()
        source["metadata"]["properties"] = [
            {"name": "cncf:cbom:shellUnresolvedCommands", "value": "0"},
            {"name": "cncf:cbom:shellUnresolvedCategories", "value": "{}"},
            {"name": "cncf:cbom:shellFileCounts", "value": '{"scanned": 1, "parse-error": 1}'},
        ]
        bom = cbom.merge([("shell", source)], "org", "repo", "v1", "a" * 40, "", ["shell"])
        props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(props["cncf:cbom:coverage"], "partial")
        self.assertEqual(json.loads(props["cncf:cbom:shellFileCounts"]), {"scanned": 1, "parse-error": 1})
        source["metadata"]["properties"][-1]["value"] = '{"scanned": 0, "parse-error": 1}'
        with self.assertRaisesRegex(ValueError, "shell: invalid file counts"):
            cbom.merge([("shell", source)], "org", "repo", "v1", "a" * 40, "", ["shell"])

    def test_notebooks_extract_python_code_without_outputs_and_keep_coverage_partial(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            source.mkdir()
            notebook = {"metadata": {"language_info": {"name": "python"}}, "cells": [
                {"cell_type": "code", "source": ["import hashlib\n", "hashlib.sha256(b'x')\n"],
                 "outputs": [{"text": "PRIVATE OUTPUT"}]},
                {"cell_type": "code", "source": "%run other.ipynb\n"},
                {"cell_type": "code", "source": "!pip install example\nimport hashlib\nhashlib.sha256(b'x')\n"},
                {"cell_type": "markdown", "source": "not code"},
            ]}
            (source / "test.ipynb").write_text(json.dumps(notebook))
            destination = root / "cells"
            locations, counts = cbom.stage_notebooks(source, destination)
            self.assertEqual(locations, {"cell-00000000.py": "test.ipynb#cell-1",
                                         "cell-00000001.py": "test.ipynb#cell-3"})
            self.assertEqual(counts, {"staged-cells": 2, "unsupported-syntax": 1,
                                      "shell-escape-cells": 1, "shell-escape-lines": 1})
            self.assertEqual((destination / "cell-00000001.py").read_text().splitlines()[0], "")
            self.assertNotIn("PRIVATE OUTPUT", (destination / "cell-00000000.py").read_text())
            doc = document()
            doc["components"][0]["evidence"]["occurrences"][0]["location"] = "/src/cell-00000000.py:2"
            cbom.notebook_evidence(doc, locations)
            self.assertEqual(doc["components"][0]["evidence"]["occurrences"][0]["location"],
                             "test.ipynb#cell-1:2")
            bom = cbom.merge([("notebook-python", doc)], "o", "r", "v1", "a" * 40, "", ["jupyter"])
            props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
            self.assertEqual(props["cncf:cbom:coverage"], "partial")
            self.assertEqual(json.loads(props["cncf:cbom:unsupportedLanguages"]), ["jupyter"])

    def test_notebooks_do_not_treat_unknown_kernels_as_python(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            source.mkdir()
            (source / "test.ipynb").write_text(json.dumps({
                "metadata": {"kernelspec": {"language": "julia"}},
                "cells": [{"cell_type": "code", "source": "println(1)"}]}))
            locations, counts = cbom.stage_notebooks(source, root / "cells")
            self.assertEqual(locations, {})
            self.assertEqual(counts, {"other-or-unknown-kernel": 1})

    def test_cbomkit_source_index_retains_paths_without_nested_module_markers(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            for name in ("go/a.go", "go/child/a.go", "go/child/go.mod",
                         "java/pom.xml", "java/src/Main.java", "python/setup.py",
                         "python/pyproject.toml", "python/main.py", "web/main.ts"):
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("source")
            target = root / "target"
            cbom.stage_cbomkit(source, target)
            self.assertEqual((target / "go/child/a.go").read_text(), "source")
            self.assertFalse((target / "go/child/go.mod").exists())
            self.assertFalse((target / "python/setup.py").exists())
            self.assertTrue((target / "go.mod").is_file())
            self.assertTrue((target / "pyproject.toml").is_file())
            self.assertTrue((target / "pom.xml").is_file())

    def test_language_index_preserves_sources_and_relevant_manifests(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            for name in ("nested/main.js", "nested/main.ts", "nested/package.json",
                         "nested/main.go", "nested/main.cs", "nested/obj/generated.cs"):
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("source")
            cbom.stage_language(source, root / "javascript", {"javascript", "typescript"}, {"package.json"})
            self.assertEqual({str(p.relative_to(root / "javascript")) for p in (root / "javascript").rglob("*")
                              if p.is_file()}, {"nested/main.js", "nested/main.ts", "nested/package.json"})
            cbom.stage_language(source, root / "csharp", {"csharp"})
            self.assertEqual({str(p.relative_to(root / "csharp")) for p in (root / "csharp").rglob("*")
                              if p.is_file()}, {"nested/main.cs"})

    def test_typescript_only_uses_js_engine_but_reports_typescript(self):
        bom = cbom.merge([("javascript", document())], "o", "r", "v1", "b" * 40, "", ["typescript"])
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(json.loads(properties["cncf:cbom:scannedLanguages"]), ["typescript"])
        self.assertEqual(properties["cncf:cbom:coverage"], "source-only")

    def test_merge_removes_raw_key_values_and_relativizes_evidence(self):
        value = document()
        value["components"][0]["evidence"]["occurrences"][0]["location"] = "/src/main.go"
        value["components"][0]["cryptoProperties"]["relatedCryptoMaterialProperties"] = {
            "type": "secret-key", "value": "private source literal"}
        bom = cbom.merge([("go", value)], "o", "r", "v1", "a" * 40, "", ["go"])
        component = bom["components"][0]
        self.assertEqual(component["evidence"]["occurrences"][0]["location"], "main.go")
        self.assertNotIn("value", component["cryptoProperties"]["relatedCryptoMaterialProperties"])

    def test_invalid_producer_format_and_duplicate_refs_fail(self):
        for field, value in (("bomFormat", "SPDX"), ("specVersion", "1.5")):
            bad = document()
            bad[field] = value
            with self.assertRaises(ValueError):
                cbom.merge([("go", bad)], "o", "r", "v1", "a" * 40, "", ["go"])
        bad = document()
        bad["components"].append(copy.deepcopy(bad["components"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            cbom.merge([("go", bad)], "o", "r", "v1", "a" * 40, "", ["go"])

    def test_unused_producer_tool_and_annotation_refs_are_not_merged(self):
        value = document()
        tool = {"type": "application", "name": "cdxgen", "bom-ref": "tool"}
        value["metadata"]["tools"] = {"components": [tool]}
        value["annotations"] = [{"annotator": {"component": tool}}]
        bom = cbom.merge([("javascript", value)], "o", "r", "v1", "a" * 40, "", ["javascript"])
        self.assertNotIn("annotations", bom)
        self.assertEqual(len(bom["components"]), 1)

    def test_merge_retains_nested_metadata_components_and_graph(self):
        value = document()
        value["metadata"]["component"]["components"] = [
            {"type": "application", "name": "frontend", "bom-ref": "frontend"}]
        value["metadata"]["component"]["components"][0]["components"] = [{
            "type": "cryptographic-asset", "name": "nested", "bom-ref": "nested",
            "cryptoProperties": {"assetType": "algorithm"}}]
        value["dependencies"].append({"ref": "frontend", "dependsOn": ["sha"]})
        bom = cbom.merge([("javascript", value)], "o", "r", "v1", "a" * 40, "", ["javascript"])
        self.assertEqual(bom["metadata"]["component"]["components"][0]["bom-ref"],
                         "javascript:frontend")
        self.assertIn({"ref": "javascript:frontend", "dependsOn": ["javascript:sha"]},
                      bom["dependencies"])
        self.assertEqual(cbom.crypto_asset_count(bom["components"] + [bom["metadata"]["component"]]), 2)
        with tempfile.TemporaryDirectory() as work:
            for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
                schema = {"$schema": "http://json-schema.org/draft-07/schema#",
                          "$id": "http://cyclonedx.org/schema/" + name, "type": "object"}
                Path(work, name).write_text(json.dumps(schema))
            cbom.validate(bom, Path(work))

    def test_merge_overlapping_javascript_metadata_preserves_component_and_graph(self):
        value = document()
        package = {"type": "library", "name": "pkg", "version": "1",
                   "purl": "pkg:npm/pkg@1", "bom-ref": "pkg",
                   "properties": [{"name": "source", "value": "package"}],
                   "evidence": {"occurrences": [{"location": "/src/main.js"}]}}
        value["components"].append(package)
        value["metadata"]["component"]["components"] = [{
            "type": "application", "name": "pkg", "version": "1",
            "purl": "pkg:npm/pkg@1", "bom-ref": "pkg",
            "properties": [{"name": "source", "value": "metadata"}],
            "description": "metadata detail",
            "components": [{"type": "library", "name": "child", "bom-ref": "child"}],
        }]
        value["dependencies"].append({"ref": "pkg", "dependsOn": ["sha", "child"]})
        original = copy.deepcopy(value)
        bom = cbom.merge([("javascript", value)], "o", "r", "v1", "a" * 40, "", ["javascript"])
        self.assertEqual(value, original)
        self.assertNotIn("javascript:pkg", [c["bom-ref"] for c in bom["components"]])
        package = bom["metadata"]["component"]["components"][0]
        self.assertEqual(package["bom-ref"], "javascript:pkg")
        self.assertEqual(package["type"], "library")
        self.assertEqual(package["description"], "metadata detail")
        self.assertEqual(package["evidence"]["occurrences"][0]["location"], "main.js")
        self.assertEqual(package["components"][0]["bom-ref"], "javascript:child")
        self.assertEqual(package["properties"], [
            {"name": "source", "value": "package"},
            {"name": "cncf:cbom:producerAlternateType", "value": "application"},
            {"name": "source", "value": "metadata"}])
        self.assertIn({"ref": "javascript:pkg",
                       "dependsOn": ["javascript:child", "javascript:sha"]}, bom["dependencies"])
        with tempfile.TemporaryDirectory() as work:
            for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
                schema = {"$schema": "http://json-schema.org/draft-07/schema#",
                          "$id": "http://cyclonedx.org/schema/" + name, "type": "object"}
                Path(work, name).write_text(json.dumps(schema))
            cbom.validate(bom, Path(work))

    def test_conflicting_or_repeated_metadata_components_fail(self):
        for change in ("purl", "type", "version", "repeated"):
            value = document()
            package = {"type": "library", "name": "pkg", "version": "1",
                       "purl": "pkg:npm/pkg@1", "bom-ref": "pkg"}
            value["components"].append(package)
            nested = copy.deepcopy(package)
            if change == "purl":
                nested["purl"] = "pkg:npm/other@1"
            elif change == "type":
                nested["type"] = "cryptographic-asset"
            elif change == "version":
                nested["version"] = "2"
            value["metadata"]["component"]["components"] = [nested]
            if change == "repeated":
                value["metadata"]["component"]["components"].append(copy.deepcopy(nested))
            with self.subTest(change=change), self.assertRaises(ValueError):
                cbom.merge([("javascript", value)], "o", "r", "v1", "a" * 40, "", ["javascript"])

    def test_invalid_javascript_component_collections_fail_cleanly(self):
        for field, invalid in (("components", [None]), ("components", [{"bom-ref": []}]),
                               ("metadata", []), ("metadata", {"component": {"components": [None]}})):
            value = document()
            value[field] = invalid
            with self.subTest(field=field, invalid=invalid), self.assertRaises(ValueError):
                cbom.merge([("javascript", value)], "o", "r", "v1", "a" * 40, "", ["javascript"])

    def test_merge_retains_component_matching_producer_root(self):
        value = document()
        parent = value["metadata"]["component"]["bom-ref"]
        value["components"].append({"type": "application", "name": "parent", "bom-ref": parent})
        bom = cbom.merge([("javascript", value)], "o", "r", "v1", "a" * 40, "", ["javascript"])
        self.assertIn("javascript:" + parent, [c["bom-ref"] for c in bom["components"]])
        root = next(d for d in bom["dependencies"] if d["ref"] == "repository")
        self.assertEqual(root["dependsOn"], ["javascript:" + parent])
        producer = next(d for d in bom["dependencies"] if d["ref"] == "javascript:" + parent)
        self.assertEqual(producer["dependsOn"], ["javascript:sha"])

    def test_unsupported_project_writes_status_not_fake_cbom(self):
        for extension in (".tcl",):
            with self.subTest(extension=extension), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                (root / ("main" + extension)).touch()
                args = ["generate-cbom.py", "--source", work, "--owner", "o", "--repo", "r",
                        "--tag", "v1", "--commit", "a" * 40, "--output", str(root / "cbom.json"),
                        "--result", str(root / "status.json")]
                with patch("sys.argv", args), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(cbom.main(), 0)
                self.assertFalse((root / "cbom.json").exists())
                self.assertEqual(json.loads((root / "status.json").read_text())["status"], "unsupported")

    def test_project_without_recognized_source_is_skipped(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "Chart.yaml").write_text("apiVersion: v2\nname: chart\n")
            args = ["generate-cbom.py", "--source", work, "--owner", "o", "--repo", "r",
                    "--tag", "v1", "--commit", "a" * 40, "--output", str(root / "cbom.json"),
                    "--result", str(root / "status.json")]
            with patch("sys.argv", args), patch.object(cbom.subprocess, "check_output") as docker:
                self.assertEqual(cbom.main(), 0)
            docker.assert_not_called()
            self.assertFalse((root / "cbom.json").exists())
            result = json.loads((root / "status.json").read_text())
            self.assertEqual(result["status"], "skipped")
            self.assertEqual(result["reason"], "no recognized source files")

    def test_chart_with_only_ci_sources_is_skipped_but_application_sources_are_not(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "charts").mkdir()
            (root / "charts/Chart.yaml").write_text("apiVersion: v2\nname: chart\n")
            (root / ".github").mkdir()
            (root / ".github/ci.tcl").write_text("puts ci\n")
            args = ["generate-cbom.py", "--source", work, "--owner", "o", "--repo", "r",
                    "--tag", "v1", "--commit", "a" * 40, "--output", str(root / "cbom.json"),
                    "--result", str(root / "status.json")]
            with patch("sys.argv", args), patch.object(cbom.subprocess, "check_output") as docker:
                self.assertEqual(cbom.main(), 0)
            docker.assert_not_called()
            self.assertFalse((root / "cbom.json").exists())
            result = json.loads((root / "status.json").read_text())
            self.assertEqual(result["status"], "skipped")
            self.assertEqual(result["reason"], "chart repository with only CI source files")
            (root / ".github/ci.sh").write_text("#!/bin/sh\n")
            with patch("sys.argv", args), patch.object(cbom.subprocess, "check_output") as docker:
                self.assertEqual(cbom.main(), 0)
            docker.assert_not_called()
            (root / ".github/ci.sh").unlink()
            (root / "charts/Chart.yaml").unlink()
            (root / ".github/Chart.yaml").touch()
            with patch("sys.argv", args), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cbom.main(), 0)
            self.assertEqual(json.loads((root / "status.json").read_text())["status"], "unsupported")
            (root / "charts/Chart.yaml").touch()
            (root / "main.tcl").touch()
            with patch("sys.argv", args), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cbom.main(), 0)
            self.assertEqual(json.loads((root / "status.json").read_text())["status"], "unsupported")

    def test_colliding_output_and_result_never_overwrite_an_existing_bom(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work, "existing.json")
            path.write_text("existing inventory")
            args = ["generate-cbom.py", "--source", work, "--owner", "o", "--repo", "r",
                    "--tag", "v1", "--commit", "a" * 40, "--output", str(path),
                    "--result", str(path)]
            with patch("sys.argv", args), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    cbom.main()
            self.assertEqual(path.read_text(), "existing inventory")

    def test_invalid_inputs_and_existing_output_write_failure_not_a_new_bom(self):
        for mode in ("owner", "repo", "commit", "source-file", "source-missing",
                     "source-comma", "output-exists"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                source = root / "source"
                if mode == "source-file":
                    source.touch()
                elif mode != "source-missing":
                    if mode == "source-comma":
                        source = root / "source,comma"
                    source.mkdir()
                    (source / "main.go").touch()
                output, result = root / "cbom.json", root / "result.json"
                if mode == "output-exists":
                    output.write_text("existing inventory")
                args = ["generate-cbom.py", "--source", str(source),
                        "--owner", "invalid/owner" if mode == "owner" else "o",
                        "--repo", "../r" if mode == "repo" else "r", "--tag", "v1",
                        "--commit", "a" * (41 if mode == "commit" else 40),
                        "--output", str(output), "--result", str(result)]
                with patch("sys.argv", args), patch.object(cbom.subprocess, "check_output") as docker, \
                        contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(cbom.main(), 1)
                docker.assert_not_called()
                self.assertEqual(json.loads(result.read_text())["status"], "failed")
                if mode == "output-exists":
                    self.assertEqual(output.read_text(), "existing inventory")
                else:
                    self.assertFalse(output.exists())

    def test_all_detected_engines_run_and_failure_prevents_publication(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in ("a.go", "b.java", "c.py", "d.js", "e.ts", "f.rs", "g.cs"):
                (root / name).touch()
            args = ["generate-cbom.py", "--source", work, "--owner", "o", "--repo", "r",
                    "--tag", "v1", "--commit", "a" * 40, "--output", str(root / "cbom.json"),
                    "--result", str(root / "status.json")]
            called = []

            def scanner(source, language, image_id, output):
                called.append(language)
                return document()
            with patch("sys.argv", args), patch.object(cbom, "scan", side_effect=scanner), \
                    patch.object(cbom, "validate"), \
                    patch.object(cbom.subprocess, "check_output", return_value="sha256:test\n"):
                self.assertEqual(cbom.main(), 0)
            self.assertEqual(sorted(called), ["csharp", "go", "java", "javascript", "python", "rust"])
            self.assertEqual(len(json.loads((root / "cbom.json").read_text())["components"]), 6)
            (root / "cbom.json").unlink()
            with patch("sys.argv", args), patch.object(cbom, "scan", side_effect=RuntimeError("java failed")), \
                    patch.object(cbom.subprocess, "check_output", return_value="sha256:test\n"), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cbom.main(), 1)
            self.assertFalse((root / "cbom.json").exists())
            self.assertEqual(json.loads((root / "status.json").read_text())["status"], "failed")

    def test_zagware_languages_use_isolated_scanners(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in ("a.c", "b.cpp", "c.h", "d.rb", "e.php", "f.kt", "g.kts", "h.mm", "i.m"):
                (root / name).touch()
            args = ["generate-cbom.py", "--source", work, "--owner", "o", "--repo", "r",
                    "--tag", "v1", "--commit", "a" * 40, "--output", str(root / "cbom.json"),
                    "--result", str(root / "status.json")]
            calls = []

            def scanner(source, language, image_id, output):
                calls.append((language, sorted(cbom.inventory(source))))
                return document()
            with patch("sys.argv", args), patch.object(cbom, "scan", side_effect=scanner), \
                    patch.object(cbom, "validate"), \
                    patch.object(cbom.subprocess, "check_output", return_value="sha256:test\n"):
                self.assertEqual(cbom.main(), 0)
            self.assertCountEqual(calls, [
                ("c", ["c", "c++", "c/c++", "objective-c++", "objective-c/matlab"]), ("kotlin", ["kotlin"]),
                ("ruby", ["ruby"]), ("php", ["php"])])
            result = json.loads((root / "status.json").read_text())
            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["unsupported_languages"], ["objective-c/matlab"])

    def test_cuda_scans_c_patterns_without_claiming_cuda_support(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "kernel.cu").touch()
            args = ["generate-cbom.py", "--source", work, "--owner", "o", "--repo", "r",
                    "--tag", "v1", "--commit", "a" * 40, "--output", str(root / "cbom.json"),
                    "--result", str(root / "status.json")]
            calls = []

            def scanner(source, language, image_id, output):
                calls.append((language, cbom.inventory(source)))
                return document()
            with patch("sys.argv", args), patch.object(cbom, "scan", side_effect=scanner), \
                    patch.object(cbom, "validate"), \
                    patch.object(cbom.subprocess, "check_output", return_value="sha256:test\n"):
                self.assertEqual(cbom.main(), 0)
            self.assertEqual(calls, [("cuda-partial", ["cuda"])])
            result = json.loads((root / "status.json").read_text())
            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["unsupported_languages"], ["cuda"])

    def test_docker_has_no_credentials_builds_network_or_socket(self):
        with tempfile.TemporaryDirectory() as work:
            output = Path(work)
            (output / "cbom.json").write_text(json.dumps(document()))
            (output / "zagware-stats.json").write_text('{"files_seen": 1}')
            (output / "reachables.json").write_text("[]")
            (output / "usages.json").write_text('{"objectSlices":[],"userDefinedTypes":[]}')
            for language in ("go", "go-zagware", "java", "python", "javascript", "csharp", "c", "kotlin", "shell", "ruby", "php"):
                with patch.object(cbom.subprocess, "Popen") as process:
                    process.return_value.wait.return_value = 0
                    cbom.scan(Path("/source"), language, "sha256:fixed", output)
                command = process.call_args.args[0]
                self.assertIn("--network=none", command)
                self.assertIn("--read-only", command)
                self.assertIn("--cap-drop=ALL", command)
                self.assertIn("type=bind,src=/source,dst=/src,readonly", command)
                self.assertEqual(command[command.index("--entrypoint") + 2], "sha256:fixed")
                self.assertNotIn("docker.sock", " ".join(command))
                self.assertNotIn("TOKEN", " ".join(command))
                self.assertNotIn("AWS", " ".join(command))
                if language == "java":
                    self.assertIn("CBOMKIT_JAVA_REQUIRE_BUILD=false", command)
                    self.assertIn("-Xmx4g", command)
                if language == "python":
                    self.assertIn("-Xmx5g", command)
                if language == "javascript":
                    self.assertIn("--no-install-deps", command)
                    self.assertIn("--reachables-slices-file", command)
                if language == "csharp":
                    self.assertNotIn("--build", command)
                    self.assertNotIn("--restore", command)

    def test_zagware_uninspected_files_fail_without_disclosing_paths(self):
        with tempfile.TemporaryDirectory() as work:
            output = Path(work)
            (output / "zagware-stats.json").write_text(json.dumps({
                "not_inspected": [{"path": "private/source.rb", "reason": "too-large"}]}))
            with patch.object(cbom.subprocess, "Popen") as process:
                process.return_value.wait.return_value = 1
                with self.assertRaisesRegex(RuntimeError, "^ruby: 1 source files not inspected; raw details withheld$"):
                    cbom.scan(Path("/source"), "ruby", "sha256:fixed", output)

    def test_c_oversized_files_report_partial_without_disclosing_paths(self):
        with tempfile.TemporaryDirectory() as work:
            output = Path(work)
            source = output / "source"
            source.mkdir()
            (source / "main.c").touch()
            (source / "other.c").touch()
            (source / "large.h").touch()
            (output / "cbom.json").write_text(json.dumps(document()))
            (output / "zagware-stats.json").write_text(json.dumps({
                "files_seen": 3, "not_inspected": [["large.h", "too-large"]]}))
            with patch.object(cbom.subprocess, "Popen") as process:
                process.return_value.wait.return_value = 0
                scanned = cbom.scan(source, "c", "sha256:fixed", output)
            bom = cbom.merge([("c", scanned)], "o", "r", "v1", "a" * 40, "", ["c", "c/c++"])
            props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
            self.assertEqual(props["cncf:cbom:coverage"], "partial")
            self.assertEqual(json.loads(props["cncf:cbom:zagwareCFileCounts"]),
                             {"scanned": 2, "too-large": 1, "languages": {
                                 "c": {"scanned": 2, "too-large": 0},
                                 "c/c++": {"scanned": 0, "too-large": 1}}})
            self.assertEqual(json.loads(props["cncf:cbom:unscannedLanguages"]), ["c/c++"])
            self.assertNotIn("large.h", json.dumps(bom))
            for stats in ({"files_seen": 1, "not_inspected": [["large.h", "too-large"]]},
                          {"files_seen": 2, "not_inspected": [["bad.h", "unreadable"]]}):
                (output / "zagware-stats.json").write_text(json.dumps(stats))
                with patch.object(cbom.subprocess, "Popen") as process:
                    process.return_value.wait.return_value = 0
                    with self.assertRaisesRegex(ValueError, "invalid uninspected"):
                        cbom.scan(source, "c", "sha256:fixed", output)

    def test_scanner_reports_heap_failure_without_source_logs(self):
        def start(*args, **kwargs):
            kwargs["stdout"].write(b"java.lang.OutOfMemoryError: private source literal\n")
            return Mock(wait=Mock(return_value=1))
        with tempfile.TemporaryDirectory() as work, \
                patch.object(cbom.subprocess, "Popen", side_effect=start):
            with self.assertRaisesRegex(RuntimeError, "^java: scanner ran out of Java heap; raw logs withheld$"):
                cbom.scan(Path("/source"), "java", "sha256:fixed", Path(work))

    def test_partition_recovery_retains_graph_and_marks_unscanned_files(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            source.mkdir()
            for name in ("ok.js", "bad.ts", "also.js"):
                (source / name).write_text("source")

            def scanner(staged, language, image_id, output, timeout):
                names = {path.name for path in cbom.source_files(staged)}
                if "bad.ts" in names:
                    raise cbom.RecoverableScanError("parse failed")
                return document()
            with patch.object(cbom, "scan", side_effect=scanner):
                parts, info = cbom.scan_partitions(source, "javascript", "image", root)
            self.assertEqual(info["scanned"], 2)
            self.assertEqual(info["unscanned"], 1)
            self.assertEqual(info["languages"]["typescript"], {"scanned": 0, "unscanned": 1})
            bom = cbom.merge(parts, "o", "r", "v1", "a" * 40, "", ["javascript", "typescript"],
                             {"javascript": info})
            props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
            self.assertEqual(props["cncf:cbom:coverage"], "partial")
            self.assertEqual(json.loads(props["cncf:cbom:scannedLanguages"]), ["javascript"])
            self.assertEqual(json.loads(props["cncf:cbom:unscannedLanguages"]), ["typescript"])
            self.assertEqual(len({c["bom-ref"] for c in bom["components"]}), 2)
            refs = {c["bom-ref"] for c in bom["components"]}
            root_deps = next(d for d in bom["dependencies"] if d["ref"] == "repository")
            self.assertEqual(set(root_deps["dependsOn"]), refs)

    def test_go_timeout_uses_zagware_fallback(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "input"
            source.mkdir()
            (source / "bad.go").touch()
            (source / "good.go").touch()
            args = ["generate-cbom.py", "--source", str(source), "--owner", "o", "--repo", "r",
                    "--tag", "v1", "--commit", "a" * 40, "--output", str(root / "cbom.json"),
                    "--result", str(root / "result.json")]

            def scanner(staged, language, image_id, output, timeout=600):
                if language == "go":
                    raise cbom.RecoverableScanError("go: scan timed out")
                self.assertEqual(language, "go-zagware")
                return document()
            with patch("sys.argv", args), patch.object(cbom, "scan", side_effect=scanner), \
                    patch.object(cbom, "validate"), \
                    patch.object(cbom.subprocess, "check_output", return_value="sha256:test\n"), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cbom.main(), 0)
            result = json.loads((root / "result.json").read_text())
            self.assertEqual(result["status"], "generated")
            bom = json.loads((root / "cbom.json").read_text())
            props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
            self.assertEqual(json.loads(props["cncf:cbom:scannedLanguages"]), ["go"])
            self.assertTrue(any(c["bom-ref"].startswith("go-zagware:") for c in bom["components"]))

    def test_partition_recovery_is_bounded_and_unknown_errors_fail(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            source.mkdir()
            for name in ("a.py", "b.py"):
                (source / name).touch()
            with patch.object(cbom, "scan", side_effect=RuntimeError("docker unavailable")):
                with self.assertRaisesRegex(RuntimeError, "docker unavailable"):
                    cbom.scan_partitions(source, "python", "image", root)
            with patch.object(cbom, "scan", side_effect=cbom.RecoverableScanError("failed")), \
                    patch.object(cbom, "RECOVERY_SCANS", 1):
                with self.assertRaisesRegex(RuntimeError, "could not analyze any"):
                    cbom.scan_partitions(source, "python", "image", root)
            calls = []

            def scanner(staged, language, image_id, output, timeout):
                calls.append(timeout)
                if len(calls) == 1:
                    raise cbom.RecoverableScanError("failed")
                return document()
            with patch.object(cbom, "scan", side_effect=scanner), patch.object(cbom, "RECOVERY_SCANS", 2):
                parts, info = cbom.scan_partitions(source, "python", "image", root)
            self.assertEqual(len(parts), 1)
            self.assertEqual((info["scanned"], info["unscanned"], info["attempts"]), (1, 1, 2))
            self.assertTrue(all(0 < timeout <= 120 for timeout in calls))

    def test_partition_recovery_does_not_repeat_failed_whole_scan(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            source.mkdir()
            for name in ("a.py", "b.py", "c.py", "d.py"):
                (source / name).touch()
            sizes = []

            def scanner(staged, language, image_id, output, timeout):
                sizes.append(sum(1 for path in cbom.source_files(staged) if path.suffix == ".py"))
                return document()
            with patch.object(cbom, "scan", side_effect=scanner):
                _, info = cbom.scan_partitions(source, "python", "image", root)
            self.assertEqual(sizes, [2, 2])
            self.assertEqual((info["scanned"], info["unscanned"]), (4, 0))

    def test_partial_partition_with_zero_assets_is_not_zero_findings(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "input"
            source.mkdir()
            (source / "bad.py").touch()
            (source / "good.py").touch()
            output, result = root / "cbom.json", root / "result.json"
            args = ["generate-cbom.py", "--source", str(source), "--owner", "o", "--repo", "r",
                    "--tag", "v1", "--commit", "a" * 40, "--output", str(output), "--result", str(result)]

            def scanner(staged, language, image_id, output, timeout=600):
                if any(path.name == "bad.py" for path in cbom.source_files(staged)):
                    raise cbom.RecoverableScanError("python: parser failed")
                value = document()
                value["components"] = []
                value["dependencies"] = [{"ref": "root", "dependsOn": []}]
                return value

            with patch("sys.argv", args), patch.object(cbom, "scan", side_effect=scanner), \
                    patch.object(cbom, "validate"), \
                    patch.object(cbom.subprocess, "check_output", return_value="sha256:test\n"), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cbom.main(), 0)
            outcome = json.loads(result.read_text())
            self.assertEqual(outcome["status"], "partial")
            self.assertIsNone(outcome["zero_findings"])
            self.assertEqual(outcome["partitioned_scans"]["python"]["unscanned"], 1)
            self.assertEqual(outcome["partitioned_scans"]["python"]["reason"], "python: parser failed")

    def test_rust_index_excludes_upstream_execution_and_retains_nested_sources(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            for name in ("src/main.rs", "src/bin/tool.rs", "nested/src/main.rs", "build.rs",
                         ".cargo/config.toml", "Cargo.toml", "rust-toolchain.toml"):
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("upstream")
            target = root / "target"
            cbom.stage_rust(source, target)
            manifest = (target / "Cargo.toml").read_text()
            self.assertIn('path = "nested/src/main.rs"', manifest)
            self.assertIn('path = "src/bin/tool.rs"', manifest)
            self.assertIn("build = false", manifest)
            self.assertNotIn("upstream", manifest)
            self.assertFalse((target / ".cargo").exists())
            self.assertFalse((target / "rust-toolchain.toml").exists())
            self.assertTrue((target / "Cargo.lock").exists())

    def test_dotnet_outputs_excluded_without_hiding_rust_or_go_bin_sources(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in ("bin/Main.cs", "obj/Generated.cs", "src/bin/tool.rs", "bin/main.go"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            self.assertEqual(cbom.inventory(root), ["go", "rust"])

    def test_rust_conversion_retains_producer_names_locations_and_material_indicators(self):
        report = {
            "tool": {"version": "4.4.0"}, "options": {"backend": "stable"},
            "stats": {"file_count": 1}, "diagnostics": [],
            "crypto": {"components": [{
                "id": "hash", "kind": "hash", "algorithm": "SHA-256", "provider": "sha2",
                "position": {"filename": "nested/main.rs", "line": 4, "column": 5},
            }], "materials": [{
                "id": "key", "kind": "secret", "name": "key",
                "position": {"filename": "nested/main.rs", "line": 5, "column": 1},
            }]},
        }
        converted = cbom.rust_document(report)
        self.assertEqual(converted["components"][0]["name"], "SHA-256")
        self.assertEqual(converted["components"][0]["evidence"]["occurrences"][0]["location"],
                         "nested/main.rs")
        self.assertEqual(converted["components"][1]["cryptoProperties"]["assetType"],
                         "related-crypto-material")
        degraded = copy.deepcopy(report)
        degraded["diagnostics"] = [
            {"kind": "macro", "message": "private source literal"},
            {"kind": "module-resolution", "message": "private source literal"},
            {"kind": "import-resolution", "message": "private source literal"},
            {"kind": "macro", "message": "private source literal"},
        ]
        bom = cbom.merge([("rust", cbom.rust_document(degraded))],
                         "o", "r", "v1", "a" * 40, "", ["rust"])
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(properties["cncf:cbom:coverage"], "partial")
        self.assertEqual(json.loads(properties["cncf:cbom:rustDiagnosticCounts"]),
                         {"macro": 2, "module-resolution": 1, "import-resolution": 1})
        self.assertNotIn("private source literal", json.dumps(bom))
        parse = copy.deepcopy(report)
        parse["stats"] = {"file_count": 0, "crypto_library_count": 0,
                          "crypto_component_count": 0, "crypto_material_count": 0}
        parse["crypto"] = None
        parse["diagnostics"] = [{"kind": "parse", "message": "private source literal"}]
        bom = cbom.merge([("rust", cbom.rust_document(parse))],
                         "o", "r", "v1", "a" * 40, "", ["rust"])
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(properties["cncf:cbom:coverage"], "partial")
        self.assertEqual(json.loads(properties["cncf:cbom:scannedLanguages"]), [])
        self.assertEqual(json.loads(properties["cncf:cbom:unscannedLanguages"]), ["rust"])
        self.assertEqual(properties["cncf:cbom:rustAnalyzedFiles"], "0")
        self.assertEqual(json.loads(properties["cncf:cbom:rustDiagnosticCounts"]), {"parse": 1})
        negative = copy.deepcopy(report)
        negative["crypto"] = None
        negative["stats"].update(crypto_library_count=0, crypto_component_count=0,
                                 crypto_material_count=0)
        self.assertEqual(cbom.rust_document(negative)["components"], [])
        for change in ("diagnostics", "missing-diagnostics", "backend", "version", "empty", "shape", "identity"):
            bad = copy.deepcopy(report)
            if change == "diagnostics":
                bad["diagnostics"] = [{"kind": "parse-failed", "message": "private source literal"}]
            elif change == "missing-diagnostics":
                del bad["diagnostics"]
            elif change == "backend":
                bad["options"]["backend"] = "compiler"
            elif change == "version":
                bad["tool"]["version"] = "unknown"
            elif change == "empty":
                bad["stats"]["file_count"] = 0
            elif change == "shape":
                bad["crypto"]["components"] = {}
            else:
                bad["crypto"]["components"][0].pop("position")
            with self.subTest(change=change), self.assertRaises((ValueError, RuntimeError)):
                cbom.rust_document(bad)
        with tempfile.TemporaryDirectory() as work:
            output = Path(work)
            (output / "rusi.json").write_text(json.dumps(report))
            with patch.object(cbom.subprocess, "Popen") as process:
                process.return_value.wait.return_value = 0
                cbom.scan(Path("/source"), "rust", "sha256:fixed", output)
            command = process.call_args.args[0]
            self.assertIn("CARGO_NET_OFFLINE=true", command)
            self.assertEqual(command[command.index("--backend") + 1], "stable")
            self.assertNotIn("--deps", command)

    def test_dosai_locations_and_findings_are_preserved_and_namespaced(self):
        producer = document()
        producer["components"][0]["properties"] = [
            {"name": "dosai:location", "value": "nested/Example.cs:4:12"}]
        producer["vulnerabilities"] = [{
            "bom-ref": "finding", "id": "weak-crypto", "affects": [{"ref": "sha"}]}]
        bom = cbom.merge([("csharp", cbom.dosai_evidence(producer))],
                         "o", "r", "v1", "a" * 40, "", ["csharp"])
        self.assertEqual(bom["components"][0]["evidence"]["occurrences"][0],
                         {"location": "nested/Example.cs", "line": 4, "offset": 12})
        self.assertEqual(bom["vulnerabilities"][0]["bom-ref"], "csharp:finding")
        self.assertEqual(bom["vulnerabilities"][0]["affects"][0]["ref"], "csharp:sha")
        producer["components"][0]["properties"][0]["value"] = "invalid"
        with self.assertRaisesRegex(ValueError, "invalid source location"):
            cbom.dosai_evidence(producer)

    def test_silent_cdxgen_analyzer_failure_is_not_zero_findings(self):
        with tempfile.TemporaryDirectory() as work:
            output = Path(work)
            (output / "cbom.json").write_text(json.dumps(document()))
            with patch.object(cbom.subprocess, "Popen") as process:
                process.return_value.wait.return_value = 0
                with self.assertRaisesRegex(RuntimeError, "source analysis did not produce"):
                    cbom.scan(Path("/source"), "javascript", "sha256:fixed", output)

    def test_scanner_nonzero_missing_output_invalid_json_and_logged_failures(self):
        for language in ("go", "java", "python", "javascript", "rust", "csharp"):
            for mode in ("nonzero", "no-output", "invalid-json", "logged-failure"):
                if mode == "logged-failure" and language != "javascript":
                    continue
                with self.subTest(language=language, mode=mode), tempfile.TemporaryDirectory() as work:
                    output = Path(work)

                    def process(command, stdout, stderr):
                        if mode != "no-output":
                            (output / ("rusi.json" if language == "rust" else "cbom.json")).write_text(
                                "not JSON" if mode == "invalid-json" else json.dumps(document()))
                        (output / "reachables.json").write_text("[]")
                        (output / "usages.json").write_text("{}")
                        if mode == "logged-failure":
                            stdout.write(b"WARN: atom exited with status 1; private source literal\n")
                        return Mock(wait=lambda timeout: 1 if mode == "nonzero" else 0)

                    with patch.object(cbom.subprocess, "Popen", side_effect=process):
                        with self.assertRaises((RuntimeError, ValueError)) as error:
                            cbom.scan(Path("/source"), language, "sha256:fixed", output)
                    self.assertNotIn("private source literal", str(error.exception))

    def test_timeout_removes_only_the_named_container(self):
        with tempfile.TemporaryDirectory() as work:
            with patch.object(cbom.subprocess, "Popen") as process, \
                    patch.object(cbom.subprocess, "run") as remove:
                process.return_value.wait.side_effect = [subprocess.TimeoutExpired("docker", 600), 0]
                with self.assertRaisesRegex(RuntimeError, "timed out"):
                    cbom.scan(Path("/source"), "go", "sha256:test", Path(work))
                command = process.call_args.args[0]
                self.assertEqual(remove.call_args.args[0], ["docker", "rm", "-f", command[4]])


class SummaryTests(unittest.TestCase):
    def test_successful_workers_with_wrong_total_or_failed_job_are_not_success(self):
        for planned, job_result in ((2, "success"), (1, "failure"), (1, "cancelled")):
            with self.subTest(planned=planned, job_result=job_result), tempfile.TemporaryDirectory() as work, \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                root = Path(work)
                result = {"uploaded": 1, "failed": [], "unsupported": [],
                          "partial": [], "zero_findings": [], "items": [{}]}
                (root / "worker-0.json").write_text(json.dumps(result))
                self.assertEqual(summary.summarize(root, 1, planned, job_result), 1)

    def test_missing_results_fail(self):
        with tempfile.TemporaryDirectory() as work, contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(summary.summarize(Path(work), 2, 4, "failure"), 1)

    def test_partial_unsupported_and_skipped_are_not_scanner_failures(self):
        with tempfile.TemporaryDirectory() as work, contextlib.redirect_stdout(io.StringIO()):
            root = Path(work)
            result = {"uploaded": 1, "failed": [], "unsupported": ["o/r@v1"],
                      "skipped": ["o/chart@v1"], "partial": ["o/p@v1"],
                      "zero_findings": [], "items": [{}, {}, {}]}
            (root / "worker-0.json").write_text(json.dumps(result))
            self.assertEqual(summary.summarize(root, 1, 3, "success"), 0)
            result["failed"] = ["o/p@v1"]
            (root / "worker-0.json").write_text(json.dumps(result))
            self.assertEqual(summary.summarize(root, 1, 3, "success"), 1)

    def test_summary_counts_unsupported_languages_without_failure(self):
        with tempfile.TemporaryDirectory() as work, contextlib.redirect_stdout(io.StringIO()) as output:
            root = Path(work)
            result = {"uploaded": 1, "failed": [], "unsupported": ["o/r@v1"],
                      "skipped": [], "partial": ["o/p@v1"], "zero_findings": [],
                      "items": [{"unsupported_languages": ["lua", "perl"]},
                                {"unsupported_languages": ["lua"]}]}
            (root / "worker-0.json").write_text(json.dumps(result))
            self.assertEqual(summary.summarize(root, 1, 2, "success"), 0)
            self.assertIn("| lua | 2 |", output.getvalue())
            self.assertIn("| perl | 1 |", output.getvalue())


class ValidationTests(unittest.TestCase):
    def test_schema_errors_do_not_echo_document_contents(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
                schema = {"$schema": "http://json-schema.org/draft-07/schema#",
                          "$id": "http://cyclonedx.org/schema/" + name, "type": "object",
                          "properties": {"bomFormat": {"const": "CycloneDX"}}}
                (root / name).write_text(json.dumps(schema))
            with self.assertRaisesRegex(ValueError, "CycloneDX validation failed") as error:
                cbom.validate({"bomFormat": "private source literal"}, root)
            self.assertNotIn("private source literal", str(error.exception))

    def test_graph_and_private_material_rejected_after_schema_validation(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
                schema = {"$schema": "http://json-schema.org/draft-07/schema#",
                          "$id": "http://cyclonedx.org/schema/" + name, "type": "object"}
                (root / name).write_text(json.dumps(schema))
            cbom.validate(document(), root)
            bad = document()
            bad["components"].append(copy.deepcopy(bad["components"][0]))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                cbom.validate(bad, root)
            bad = document()
            bad["dependencies"][0]["dependsOn"] = ["missing"]
            with self.assertRaisesRegex(ValueError, "dangling dependency"):
                cbom.validate(bad, root)
            bad = document()
            bad["vulnerabilities"] = [{"id": "weak-crypto", "affects": [{"ref": "missing"}]}]
            with self.assertRaisesRegex(ValueError, "dangling vulnerability"):
                cbom.validate(bad, root)
            bad = document()
            bad["components"][0]["cryptoProperties"]["certificateProperties"] = {"signatureAlgorithmRef": "missing"}
            with self.assertRaisesRegex(ValueError, "dangling cryptographic"):
                cbom.validate(bad, root)
            bad = document()
            bad["components"][0]["description"] = "-----BEGIN RSA PRIVATE KEY-----"
            with self.assertRaisesRegex(ValueError, "private key"):
                cbom.validate(bad, root)


class RunnerSetupTests(unittest.TestCase):
    def test_runner_setup_installs_missing_venv_and_stops_on_install_failure(self):
        for mode in ("missing", "present", "install-fails", "docker-fails", "update-retry", "update-fails"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                util = root / "util/cbom"
                util.mkdir(parents=True)
                for name in ("runner-setup.sh", "setup.sh", "requirements.txt"):
                    shutil.copyfile(UTIL / "cbom" / name, util / name)
                binaries = root / "bin"
                binaries.mkdir()
                scripts = {
                    "python3": """#!/usr/bin/env bash
echo "python3 $*" >> "$TEST_ROOT/log"
if [ "$1" = -c ]; then test -f "$TEST_ROOT/ensurepip"; exit; fi
if [ "$1" = -m ] && [ "$2" = venv ]; then
  mkdir -p "$3/bin"
  printf '#!/usr/bin/env bash\\necho "pip $*" >> "$TEST_ROOT/log"\\n' > "$3/bin/python"
  chmod +x "$3/bin/python"
  exit 0
fi
exit 1
""",
                    "sudo": """#!/usr/bin/env bash
echo "sudo $*" >> "$TEST_ROOT/log"
if [ "$1" = apt-get ] && [ "$2" = update ]; then
  echo update >> "$TEST_ROOT/updates"
  attempts=$(wc -l < "$TEST_ROOT/updates")
  [ "$attempts" -gt "${FAIL_UPDATES:-0}" ] || exit 100
fi
if [ "$1" = apt-get ] && [ "$2" = install ]; then
  [ "${FAIL_INSTALL:-}" != 1 ] || exit 1
  touch "$TEST_ROOT/ensurepip"
fi
""",
                    "docker": """#!/usr/bin/env bash
echo "docker $*" >> "$TEST_ROOT/log"
if [ "$1" = info ] && [ "${FAIL_DOCKER:-}" = 1 ]; then exit 1; fi
""",
                    "curl": """#!/usr/bin/env bash
while [ "$#" -gt 0 ]; do
  if [ "$1" = -o ]; then touch "$2"; exit; fi
  shift
done
exit 1
""",
                    "aws": '#!/usr/bin/env bash\necho "aws $*" >> "$TEST_ROOT/log"\n',
                    "sleep": '#!/usr/bin/env bash\necho "sleep $*" >> "$TEST_ROOT/log"\n',
                }
                for name, script in scripts.items():
                    path = binaries / name
                    path.write_text(script)
                    path.chmod(0o755)
                if mode == "present":
                    (root / "ensurepip").touch()
                env = os.environ | {
                    "PATH": str(binaries) + os.pathsep + os.environ["PATH"],
                    "TEST_ROOT": str(root), "GITHUB_PATH": str(root / "github-path"),
                    "FAIL_INSTALL": "1" if mode == "install-fails" else "0",
                    "FAIL_DOCKER": "1" if mode == "docker-fails" else "0",
                    "FAIL_UPDATES": "2" if mode == "update-retry" else "4" if mode == "update-fails" else "0",
                }
                run = subprocess.run(["bash", "util/cbom/runner-setup.sh"], cwd=root,
                                     env=env, capture_output=True, text=True)
                log = (root / "log").read_text()
                if mode == "update-fails":
                    self.assertEqual(run.returncode, 100)
                    self.assertEqual(log.count("sudo apt-get update"), 4)
                    self.assertEqual([line for line in log.splitlines() if line.startswith("sleep ")],
                                     ["sleep 30", "sleep 60", "sleep 90"])
                    self.assertNotIn("sudo apt-get install", log)
                    self.assertNotIn("python3 -m venv", log)
                    self.assertIn("apt-get update failed after 4 attempts", run.stderr)
                    continue
                if mode == "update-retry":
                    self.assertEqual(log.count("sudo apt-get update"), 3)
                    self.assertIn("sleep 30", log)
                    self.assertIn("sleep 60", log)
                    self.assertNotIn("sleep 90", log)
                if mode == "install-fails":
                    self.assertNotEqual(run.returncode, 0)
                    self.assertNotIn("python3 -m venv", log)
                    self.assertNotIn("docker info", log)
                    continue
                if mode == "docker-fails":
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("docker info", log)
                    self.assertNotIn("docker build", log)
                    self.assertNotIn("aws --version", log)
                    continue
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual("sudo apt-get update -q -o APT::Update::Error-Mode=any" in log,
                                 mode in ("missing", "update-retry"))
                self.assertEqual("sudo apt-get install -y -q python3-venv" in log,
                                 mode in ("missing", "update-retry"))
                self.assertIn("python3 -m venv .local/cbom/venv", log)
                self.assertIn("pip -m pip install --quiet -r util/cbom/requirements.txt", log)
                self.assertIn("docker info", log)
                self.assertIn("docker build --quiet -t cncf-cbom:local", log)
                self.assertIn("aws --version", log)
                self.assertEqual((root / "github-path").read_text().strip(),
                                 str(root / ".local/cbom/venv/bin"))


class WorkflowTests(unittest.TestCase):
    def test_cbom_defaults_and_parallel_job_wiring(self):
        workflow = json.loads(subprocess.check_output([
            "yq", "-o=json", ".", str(UTIL.parent / ".github/workflows/generate-sbom.yml")], text=True))
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["bom_kinds"]["default"], "both")
        jobs = workflow["jobs"]
        self.assertEqual(
            jobs["plan"]["steps"][1]["env"]["BOM_KINDS"],
            "${{ github.event.inputs.bom_kinds || (vars.CBOM_ENABLED == 'false' && 'sbom' || 'both') }}")
        self.assertEqual(jobs["generate-cbom"]["needs"], "plan")
        self.assertEqual(jobs["generate"]["needs"], "plan")
        self.assertEqual(set(jobs), {"plan", "generate", "generate-cbom"})
        self.assertEqual(jobs["generate"]["with"]["repos"], "${{ needs.plan.outputs.repos }}")
        for kind, job, prefix, parallel in (
                ("sbom", "generate", "", 30), ("cbom", "generate-cbom", "cbom_", 4)):
            with self.subTest(kind=kind):
                filename = f"reusable-{kind}.yml"
                self.assertEqual(jobs[job]["uses"], f"./.github/workflows/{filename}")
                self.assertEqual(jobs[job]["if"], f"${{{{ needs.plan.outputs.{prefix}items != '0' }}}}")
                for field in ("items", "workers", "worker_list"):
                    self.assertEqual(jobs[job]["with"][field],
                                     f"${{{{ needs.plan.outputs.{prefix}{field} }}}}")
                child = json.loads(subprocess.check_output([
                    "yq", "-o=json", ".", str(UTIL.parent / ".github/workflows" / filename)], text=True))
                self.assertEqual(set(child["on"]), {"workflow_call"})
                interface = child["on"]["workflow_call"]
                self.assertEqual(set(interface["inputs"]), set(jobs[job]["with"]))
                self.assertEqual(set(interface["secrets"]), set(jobs[job]["secrets"]))
                for secret in interface["secrets"]:
                    self.assertEqual(jobs[job]["secrets"][secret], f"${{{{ secrets.{secret} }}}}")
                worker = child["jobs"]["generate"]
                self.assertFalse(worker["strategy"]["fail-fast"])
                self.assertEqual(worker["strategy"]["max-parallel"], parallel)
                self.assertEqual(worker["strategy"]["matrix"]["worker"],
                                 "${{ fromJson(inputs.worker_list) }}")
                if kind == "cbom":
                    preflight = child["jobs"]["preflight"]
                    self.assertEqual(worker["needs"], "preflight")
                    self.assertEqual(preflight["runs-on"], worker["runs-on"])
                    self.assertEqual(preflight["steps"][1]["run"], "bash util/cbom/runner-setup.sh")
                    self.assertEqual(preflight["steps"][2]["run"], "python3 util/tests/cbom-smoke.py")
                    self.assertNotIn("env", preflight)
                    self.assertTrue(all("env" not in step for step in preflight["steps"]))
                    self.assertEqual(next(step["run"] for step in worker["steps"]
                                          if step.get("name") == "Install source scanners and validator"),
                                     preflight["steps"][1]["run"])
                else:
                    self.assertNotIn("needs", worker)
                plan = next(step for step in worker["steps"]
                            if step.get("uses") == "actions/download-artifact@v4")
                self.assertEqual(plan["with"]["name"], "sbom-plan")
                command = next(step["run"] for step in worker["steps"]
                               if f"util/{kind}-worker.sh" in step.get("run", ""))
                self.assertIn('"${{ inputs.workers }}"', command)
                summary_job = child["jobs"]["summarize"]
                self.assertEqual(summary_job["needs"],
                                 ["preflight", "generate"] if kind == "cbom" else "generate")
                self.assertEqual(summary_job["if"], "${{ always() }}")
                self.assertIn("${{ needs.generate.result }}", summary_job["steps"][-1]["env"].values())
                if kind == "cbom":
                    self.assertEqual(summary_job["steps"][1]["if"],
                                     "${{ needs.preflight.result == 'success' }}")
                    self.assertEqual(summary_job["steps"][-1]["env"]["CBOM_PREFLIGHT_RESULT"],
                                     "${{ needs.preflight.result }}")
                    self.assertIn("worker matrix was not started", summary_job["steps"][-1]["run"])
        tests = json.loads(subprocess.check_output([
            "yq", "-o=json", ".", str(UTIL.parent / ".github/workflows/test-cbom.yml")], text=True))
        for event in ("pull_request", "push"):
            for kind in ("sbom", "cbom"):
                self.assertIn(f".github/workflows/reusable-{kind}.yml", tests["on"][event]["paths"])
        self.assertIn("python3 util/tests/cbom-smoke.py",
                      tests["jobs"]["scanner-smoke"]["steps"][-1]["run"])
        runner_test = tests["jobs"]["production-runner-smoke"]
        self.assertEqual(runner_test["runs-on"], "cncf-c-ubuntu-2-8-x86")
        self.assertIn("github.event_name == 'push'", runner_test["if"])
        self.assertIn("github.repository == 'cncf/sbom'", runner_test["if"])
        self.assertEqual(runner_test["steps"][1]["run"], "bash util/cbom/runner-setup.sh")
        self.assertEqual(runner_test["steps"][2]["run"], "python3 util/tests/cbom-smoke.py")


if __name__ == "__main__":
    unittest.main()
