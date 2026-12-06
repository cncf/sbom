#!/usr/bin/env python3
"""Opt-in real scanner checks: provision util/cbom/setup.sh first."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from test_cbom import UTIL, cbom


FIXTURES = UTIL / "tests/data/cbom"
LANGUAGES = ("go", "java", "python", "javascript", "typescript", "rust", "csharp")
NEGATIVE_SOURCES = {
    "go/main.go": 'package main\nfunc main() { println("hello") }\n',
    "go/go.mod": "module example.org/negative\n\ngo 1.24.0\n",
    "java/src/main/java/Example.java": 'public class Example { public String hello() { return "hello"; } }\n',
    "python/main.py": 'def hello():\n    return "hello"\n',
    "javascript/main.js": 'export function hello() { return "hello"; }\n',
    "typescript/main.ts": 'export function hello(): string { return "hello"; }\n',
    "rust/src/main.rs": 'fn main() { println!("hello"); }\n',
    "rust/src/bin/tool.rs": 'fn main() { println!("binary"); }\n',
    "rust/nested/src/main.rs": 'fn main() { println!("nested"); }\n',
    "csharp/Example.cs": 'public class Example { public string Hello() { return "hello"; } }\n',
    "csharp/nested/Example.cs": 'namespace Nested { public class Example { public string Hello() { return "hello"; } } }\n',
}


def generate(source, directory, name):
    output = directory / (name + ".json")
    result = directory / (name + "-result.json")
    subprocess.run([
        sys.executable, str(UTIL / "generate-cbom.py"), "--source", str(source),
        "--owner", "example", "--repo", "fixture", "--tag", "v1.0.0",
        "--commit", "1" * 40, "--output", str(output), "--result", str(result),
    ], check=True)
    return (json.loads(output.read_text()) if output.exists() else None,
            json.loads(result.read_text()))


def check_positive(bom, result, name):
    assert result["status"] in ("generated", "partial"), (name, result)
    assets = [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
    hashes = [c for c in assets if c["cryptoProperties"].get("oid") == "2.16.840.1.101.3.4.2.1"
              or (name == "rust" and c["name"] == "SHA-256")
              or (name == "csharp" and c["name"] == "SHA-2")]
    assert hashes, (name, "missing expected SHA-256")
    assert any(c.get("evidence", {}).get("occurrences") for c in hashes), (name, "missing evidence")
    aes = [c for c in assets if c["name"].upper().startswith("AES")]
    assert aes, (name, "missing expected AES")
    assert any(c.get("evidence", {}).get("occurrences") for c in aes), (name, "missing AES evidence")
    assert result["zero_findings"] is False
    if name == "csharp":
        assert any("SHA256.HashData" in p["value"] for c in bom["components"]
                   for p in c.get("properties", []) if p["name"] == "dosai:crypto:symbol")
        assert bom.get("vulnerabilities"), "C# weak-crypto findings were discarded"
        assert all(v["bom-ref"].startswith("csharp:") for v in bom["vulnerabilities"])
    if name == "rust":
        assert any(c["name"] == "SHA-256" and any(
            o["location"] == "src/bin/tool.rs" for o in c["evidence"]["occurrences"])
            for c in assets), "Rust src/bin source was missed"


def main():
    with tempfile.TemporaryDirectory(prefix="cbom-smoke-") as work:
        directory = Path(work)
        for language in LANGUAGES:
            bom, result = generate(FIXTURES / language, directory, language)
            check_positive(bom, result, language)
            print(f"{language}: SHA-256, AES and source evidence found", flush=True)
        canary = directory / "lifecycle-canary"
        canary.mkdir()
        cbom.scan((FIXTURES / "javascript").resolve(), "javascript", cbom.IMAGE, canary)
        assert not (canary / "unexpected-build-execution").exists(), "package lifecycle script executed"
        rust_canary = directory / "rust-canary"
        rust_canary.mkdir()
        rust_source = directory / "rust-source"
        cbom.stage_rust(FIXTURES / "rust", rust_source)
        cbom.scan(rust_source, "rust", cbom.IMAGE, rust_canary)
        assert not (rust_canary / "unexpected-build-execution").exists(), "Rust build script executed"
        rust_partial = directory / "rust-partial"
        shutil.copytree(FIXTURES / "rust", rust_partial)
        (rust_partial / "src" / "incomplete.rs").write_text(
            "mod missing;\nfn example(x: u8) -> bool { matches!(x, 1) }\n")
        bom, result = generate(rust_partial, directory, "rust-partial")
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        assert result["status"] == "partial" and not result["unsupported_languages"]
        assert properties["cncf:cbom:coverage"] == "partial"
        assert json.loads(properties["cncf:cbom:rustDiagnosticCounts"])["module-resolution"] >= 1
        assert "incomplete.rs" not in properties["cncf:cbom:rustDiagnosticCounts"]
        rust_invalid = directory / "rust-invalid"
        rust_invalid.mkdir()
        (rust_invalid / "main.rs").write_text("this is not valid Rust !!!\n")
        bom, result = generate(rust_invalid, directory, "rust-invalid")
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        assert result["status"] == "partial" and result["zero_findings"] is None
        assert result["unscanned_languages"] == ["rust"]
        assert json.loads(properties["cncf:cbom:scannedLanguages"]) == []
        assert json.loads(properties["cncf:cbom:rustDiagnosticCounts"])["parse"] >= 1
        python_partial = directory / "python-partial"
        shutil.copytree(FIXTURES / "python", python_partial)
        (python_partial / "bad.py").write_text("def invalid(:\n")
        bom, result = generate(python_partial, directory, "python-partial")
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        assert result["status"] == "partial" and properties["cncf:cbom:coverage"] == "partial"
        assert result["partitioned_scans"]["python"]["unscanned"] == 1
        assert result["partitioned_scans"]["python"]["scanned"] >= 1
        check_positive(bom, result, "python")
        js_partial = directory / "js-partial"
        shutil.copytree(FIXTURES / "javascript", js_partial / "javascript")
        shutil.copytree(FIXTURES / "typescript", js_partial / "typescript")
        parts, info = cbom.scan_partitions(js_partial, "javascript", cbom.IMAGE, directory)
        bom = cbom.merge(parts, "example", "fixture", "v1", "1" * 40, "",
                         ["javascript", "typescript"], {"javascript": info})
        cbom.validate(bom, Path(os.environ.get("CBOM_SCHEMA_DIR", cbom.ROOT.parent / ".local/cbom/schema")))
        assert info["scanned"] == 2 and info["unscanned"] == 0
        assets = [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
        locations = {o["location"] for c in assets for o in c.get("evidence", {}).get("occurrences", [])}
        assert {"javascript/main.js", "typescript/main.ts"}.issubset(locations)
        csharp_canary = directory / "csharp-canary"
        csharp_canary.mkdir()
        cbom.scan((FIXTURES / "csharp").resolve(), "csharp", cbom.IMAGE, csharp_canary)
        assert not (csharp_canary / "unexpected-build-execution").exists(), ".NET build or restore executed"

        mixed = directory / "mixed"
        shutil.copytree(FIXTURES, mixed)
        (mixed / "unsupported.rb").write_text('puts "hello"\n')
        bom, result = generate(mixed, directory, "mixed")
        check_positive(bom, result, "mixed")
        assert result["status"] == "partial" and result["unsupported_languages"] == ["ruby"]
        refs = {c["bom-ref"] for c in bom["components"]}
        assert any(ref.startswith("javascript:") for ref in refs)
        assert any(ref.startswith("python:") for ref in refs)
        assert any(ref.startswith("java:") for ref in refs)
        assert any(c["bom-ref"].startswith("rust:") and c["name"] == "SHA-512"
                   for c in bom["components"]), "nested Rust source was missed"
        assert any(ref.startswith("csharp:") for ref in refs)
        assert any(o["location"] == "csharp/nested/Example.cs" for c in bom["components"]
                   if c["bom-ref"].startswith("csharp:")
                   for o in c.get("evidence", {}).get("occurrences", [])), "nested C# source was missed"
        sha512 = [c for c in bom["components"] if c.get("cryptoProperties", {}).get("oid") == "2.16.840.1.101.3.4.2.3"]
        assert sha512, "nested second Go module's SHA-512 was missed"
        js_assets = [c for c in bom["components"] if c["bom-ref"].startswith("javascript:")]
        locations = {o["location"] for c in js_assets for o in c.get("evidence", {}).get("occurrences", [])}
        assert {"javascript/main.js", "typescript/main.ts"}.issubset(locations)
        print("mixed languages and nested Go/Rust sources retained; Ruby marked unsupported", flush=True)

        negatives = directory / "negative"
        shutil.copytree(FIXTURES, negatives)
        shutil.rmtree(negatives / "go-nested")
        for name, content in NEGATIVE_SOURCES.items():
            (negatives / name).write_text(content)
        for language in LANGUAGES:
            bom, result = generate(negatives / language, directory, "negative-" + language)
            assert result["status"] == "generated" and result["zero_findings"], (language, result)
            assert not [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
            print(f"{language}: crypto-free fixture reports zero findings", flush=True)
        unsupported = directory / "unsupported"
        unsupported.mkdir()
        (unsupported / "main.rb").write_text('puts "hello"\n')
        bom, result = generate(unsupported, directory, "unsupported")
        assert bom is None and result["status"] == "unsupported"
        print("negative and unsupported fixtures: distinct outcomes", flush=True)


if __name__ == "__main__":
    main()
