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
LANGUAGES = ("go", "java", "python", "javascript", "typescript", "rust", "csharp",
             "c", "cpp", "objcxx", "kotlin", "shell", "ruby", "php")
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
    "c/main.c": 'int main(void) { return 0; }\n',
    "cpp/main.cpp": 'int main() { return 0; }\n',
    "objcxx/main.mm": 'int main() { return 0; }\n',
    "kotlin/Main.kt": 'fun main() { println("hello") }\n',
    "shell/main.sh": '#!/bin/sh\necho "" \'\' "openssl dgst -sha256"\n',
    "ruby/main.rb": 'puts "hello"\n',
    "php/main.php": '<?php echo "hello";\n',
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
              or c["name"] == "SHA-256"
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
        c_partial = directory / "c-oversized"
        shutil.copytree(FIXTURES / "c", c_partial)
        (c_partial / "large.h").write_text("x" * (1024 * 1024 + 1))
        bom, result = generate(c_partial, directory, "c-oversized")
        check_positive(bom, result, "c")
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        assert result["status"] == "partial" and properties["cncf:cbom:coverage"] == "partial"
        assert result["zagware_c_files"] == {
            "scanned": 1, "too-large": 1, "languages": {
                "c": {"scanned": 1, "too-large": 0},
                "c/c++": {"scanned": 0, "too-large": 1}}}
        assert result["unscanned_languages"] == ["c/c++"]
        assert json.loads(properties["cncf:cbom:zagwareCFileCounts"]) == result["zagware_c_files"]
        (c_partial / "main.c").write_text("int main(void) { return 0; }\n")
        _, result = generate(c_partial, directory, "c-oversized-zero")
        assert result["status"] == "partial" and result["zero_findings"] is None
        (c_partial / "main.c").unlink()
        try:
            generate(c_partial, directory, "c-oversized-only")
            raise AssertionError("all oversized C files accepted")
        except subprocess.CalledProcessError:
            pass
        shell_partial = directory / "shell-partial"
        shell_partial.mkdir()
        (shell_partial / "main.sh").write_text('openssl dgst "$algorithm" input\ngpg --encrypt input\n')
        bom, result = generate(shell_partial, directory, "shell-partial")
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        assert result["status"] == "partial" and result["zero_findings"] is None
        assert properties["cncf:cbom:shellUnresolvedCommands"] == "2"
        assert json.loads(properties["cncf:cbom:shellUnresolvedCategories"]) == {
            "openssl": 1, "other-crypto-tool": 1}
        (shell_partial / "main.sh").write_text("sha256sum input\n")
        (shell_partial / "invalid.sh").write_text("if then\n")
        bom, result = generate(shell_partial, directory, "shell-parse-partial")
        assert result["status"] == "partial" and result["shell_files"] == {"scanned": 1, "parse-error": 1}
        assert any(c["name"] == "SHA-256" for c in bom["components"])
        assert "invalid.sh" not in json.dumps(bom)
        (shell_partial / "main.sh").write_text("echo clean\n")
        _, result = generate(shell_partial, directory, "shell-parse-zero")
        assert result["status"] == "partial" and result["zero_findings"] is None
        shell_keygen = directory / "shell-keygen"
        shell_keygen.mkdir()
        (shell_keygen / "main.sh").write_text(
            "openssl req -newkey rsa:2048 -out req.pem\n"
            "openssl genpkey -algorithm RSA -out key.pem\n"
            "openssl base64 -in input\n"
            "echo 'openssl req -newkey rsa:4096'\n")
        bom, result = generate(shell_keygen, directory, "shell-keygen")
        assert result["status"] == "partial" and result["crypto_assets"] == 2
        assert {c["name"] for c in bom["components"]} == {"RSA", "RSA-2048"}
        properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        assert json.loads(properties["cncf:cbom:shellUnresolvedCategories"]) == {"openssl": 2}
        notebook = directory / "notebook"
        notebook.mkdir()
        (notebook / "example.ipynb").write_text(json.dumps({
            "metadata": {"language_info": {"name": "python"}},
            "cells": [
                {"cell_type": "code", "source": (FIXTURES / "python/main.py").read_text(),
                 "outputs": [{"text": "PRIVATE_NOTEBOOK_OUTPUT"}]},
                {"cell_type": "code", "source": "%run other.ipynb"},
                {"cell_type": "code", "source": "!pip install example\n" +
                 (FIXTURES / "python/main.py").read_text()},
            ],
        }))
        bom, result = generate(notebook, directory, "notebook")
        check_positive(bom, result, "notebook")
        assert result["status"] == "partial" and result["unsupported_languages"] == ["jupyter"]
        assert result["notebook_cells"] == {"scanned-cells": 2, "unsupported-syntax": 1,
                                            "shell-escape-cells": 1, "shell-escape-lines": 1}
        assert "PRIVATE_NOTEBOOK_OUTPUT" not in json.dumps(bom)
        assert any(o["location"] == "example.ipynb#cell-1" for c in bom["components"]
                   for o in c.get("evidence", {}).get("occurrences", []))
        cuda = directory / "cuda"
        cuda.mkdir()
        (cuda / "main.cu").write_text(
            "#include <openssl/evp.h>\nvoid example(void) { EVP_sha256(); EVP_aes_128_gcm(); }\n")
        bom, result = generate(cuda, directory, "cuda")
        assert result["status"] == "partial" and result["unsupported_languages"] == ["cuda"]
        check_positive(bom, result, "cuda")
        assert any(o["location"] == "main.cu" for c in bom["components"]
                   for o in c.get("evidence", {}).get("occurrences", []))
        (cuda / "main.cu").write_text("int main() { return 0; }\n")
        bom, result = generate(cuda, directory, "cuda-negative")
        assert result["status"] == "partial" and result["crypto_assets"] == 0
        assert result["zero_findings"] is None
        powershell = directory / "powershell"
        powershell.mkdir()
        (powershell / "main.ps1").write_text(
            "Get-FileHash -Algorithm SHA256 input\n"
            "Get-FileHash -Alg MD5 input\n"
            "Get-FileHash @options\n"
            "[System.Security.Cryptography.SHA256]::Create('name')\n"
            "[System.Security.Cryptography.Aes]::Create()\n"
            "Write-Output 'Get-FileHash -Algorithm SHA1'\n")
        bom, result = generate(powershell, directory, "powershell")
        assert result["status"] == "partial" and result["unsupported_languages"] == ["powershell"]
        check_positive(bom, result, "powershell")
        assert {c["name"] for c in bom["components"]} == {"SHA-256", "AES", "MD5"}
        (powershell / "main.ps1").write_text(
            "Write-Output 'Get-FileHash -Algorithm SHA256'\n"
            "Get-FileHash @options\n"
            "[System.Security.Cryptography.SHA256]::Create('name')\n")
        bom, result = generate(powershell, directory, "powershell-negative")
        assert result["status"] == "partial" and result["zero_findings"] is None
        assert result["crypto_assets"] == 0
        (powershell / "main.ps1").write_text("if (\n")
        bom, result = generate(powershell, directory, "powershell-invalid")
        counts = next(p["value"] for p in bom["metadata"]["properties"]
                      if p["name"] == "cncf:cbom:powershellFileCounts")
        assert json.loads(counts) == {"scanned": 0, "parse-error": 1, "too-large": 0}
        assert result["status"] == "partial" and result["zero_findings"] is None
        swift = directory / "swift"
        (swift / "Pods").mkdir(parents=True)
        (swift / "Pods/main.swift").write_text(
            'import CryptoKit\nlet digest = SHA256.hash(data: data)\n'
            'let box = try AES.GCM.seal(data, using: key)\n'
            'let secret = "PRIVATE_SOURCE_LITERAL"\n')
        bom, result = generate(swift, directory, "swift")
        assert result["status"] == "partial" and result["unsupported_languages"] == ["swift"]
        check_positive(bom, result, "swift")
        assert "PRIVATE_SOURCE_LITERAL" not in json.dumps(bom)
        assert any(o["location"] == "Pods/main.swift" for c in bom["components"]
                   for o in c.get("evidence", {}).get("occurrences", []))
        (swift / "Pods/main.swift").write_text('let message = "SHA256.hash(data: data)"\n')
        bom, result = generate(swift, directory, "swift-negative")
        assert result["status"] == "partial" and result["crypto_assets"] == 0
        assert result["zero_findings"] is None
        (swift / "Pods/main.swift").write_text("x" * (1024 * 1024 + 1))
        bom, result = generate(swift, directory, "swift-oversized")
        counts = next(p["value"] for p in bom["metadata"]["properties"]
                      if p["name"] == "cncf:cbom:swiftFileCounts")
        assert json.loads(counts) == {"scanned": 0, "unscanned": 1}
        assert result["status"] == "partial" and result["zero_findings"] is None
        cython = directory / "cython"
        cython.mkdir()
        (cython / "python.pyx").write_text((FIXTURES / "python/main.py").read_text())
        (cython / "native.pyx").write_text("cdef int number = 1\n")
        bom, result = generate(cython, directory, "cython")
        assert result["status"] == "partial" and result["unsupported_languages"] == ["cython"]
        check_positive(bom, result, "cython")
        assert result["cython_files"] == {"scanned": 1, "unsupported-syntax": 1}
        assert any(o["location"] == "python.pyx" for c in bom["components"]
                   for o in c.get("evidence", {}).get("occurrences", []))
        (cython / "python.pyx").write_text("x = 1\n")
        bom, result = generate(cython, directory, "cython-negative")
        assert result["status"] == "partial" and result["crypto_assets"] == 0
        assert result["zero_findings"] is None
        (cython / "python.pyx").write_text("cdef int number = 2\n")
        bom, result = generate(cython, directory, "cython-unsupported")
        assert bom is None and result["status"] == "unsupported"
        assert result["cython_files"] == {"unsupported-syntax": 2}
        lua = directory / "lua"
        (lua / "nested").mkdir(parents=True)
        (lua / "nested/main.lua").write_text(
            'local digest = require("openssl.digest")\n'
            'local cipher = require("openssl.cipher")\n'
            'digest.new("sha256")\ncipher.new("aes-256-gcm")\n'
            'print("digest.new(\\"md5\\")")\n-- digest.new("md5")\n')
        (lua / "invalid.lua").write_text("local =\n")
        (lua / "large.lua").write_text("x" * (1024 * 1024 + 1))
        bom, result = generate(lua, directory, "lua")
        assert result["status"] == "partial" and result["unsupported_languages"] == ["lua"]
        check_positive(bom, result, "lua")
        assert "MD5" not in {c["name"] for c in bom["components"]}
        assert any(o["location"] == "nested/main.lua" for c in bom["components"]
                   for o in c.get("evidence", {}).get("occurrences", []))
        counts = next(p["value"] for p in bom["metadata"]["properties"]
                      if p["name"] == "cncf:cbom:luaFileCounts")
        assert json.loads(counts) == {"scanned": 1, "parse-error": 1, "too-large": 1}
        (lua / "nested/main.lua").write_text(
            'local digest = require("openssl.digest")\ndigest = something_else\n'
            'digest.new("sha256")\nprint("cipher.new(\\"aes-256-gcm\\")")\n'
            'local cipher = require("openssl.cipher")\n'
            'function test(cipher) cipher.new("aes-256-gcm") end\n')
        bom, result = generate(lua, directory, "lua-negative")
        assert result["status"] == "partial" and result["crypto_assets"] == 0
        assert result["zero_findings"] is None
        perl = directory / "perl"
        (perl / "nested").mkdir(parents=True)
        (perl / "nested/main.pm").write_text(
            'my $hash = Digest::SHA::sha256_hex($data);\n'
            "my $cipher = Crypt::CBC->new(-cipher => 'Crypt::Cipher::AES');\n"
            "my $msg = 'Digest::MD5::md5($x)';\n# Digest::MD5::md5($x)\n")
        (perl / "invalid.pl").write_text("my = ;\n")
        (perl / "large.pl").write_text("x" * (1024 * 1024 + 1))
        bom, result = generate(perl, directory, "perl")
        assert result["status"] == "partial" and result["unsupported_languages"] == ["perl"]
        check_positive(bom, result, "perl")
        assert "MD5" not in {c["name"] for c in bom["components"]}
        assert any(o["location"] == "nested/main.pm" for c in bom["components"]
                   for o in c.get("evidence", {}).get("occurrences", []))
        counts = next(p["value"] for p in bom["metadata"]["properties"]
                      if p["name"] == "cncf:cbom:perlFileCounts")
        assert json.loads(counts) == {"scanned": 1, "parse-error": 1, "too-large": 1}
        (perl / "nested/main.pm").write_text(
            "my $msg = 'Digest::SHA::sha256($x)';\n"
            "my $cipher = Crypt::CBC->new(-cipher => $dynamic);\n")
        bom, result = generate(perl, directory, "perl-negative")
        assert result["status"] == "partial" and result["crypto_assets"] == 0
        assert result["zero_findings"] is None
        objc = directory / "objc"
        objc.mkdir()
        (objc / "main.m").write_text(
            "#include <openssl/evp.h>\nvoid example(void) { EVP_sha256(); EVP_aes_128_gcm(); }\n")
        bom, result = generate(objc, directory, "objc")
        assert result["status"] == "partial"
        assert result["unsupported_languages"] == ["objective-c/matlab"]
        check_positive(bom, result, "objc")
        shell_invalid = directory / "shell-invalid"
        shell_invalid.mkdir()
        (shell_invalid / "main.sh").write_text("if then\n")
        output = directory / "shell-invalid-output"
        output.mkdir()
        try:
            cbom.scan(shell_invalid.resolve(), "shell", cbom.IMAGE, output)
            raise AssertionError("invalid shell source accepted")
        except RuntimeError as error:
            assert "shell: scanner exited" in str(error)
        go_parts, go_info = cbom.scan_partitions(FIXTURES / "go", "go", cbom.IMAGE, directory)
        go_bom = cbom.merge(go_parts, "example", "fixture", "v1", "1" * 40, "",
                             ["go"], {"go": go_info})
        cbom.validate(go_bom, Path(os.environ.get("CBOM_SCHEMA_DIR", cbom.ROOT.parent / ".local/cbom/schema")))
        assert go_info["scanned"] > 0 and go_info["unscanned"] == 0
        check_positive(go_bom, {"status": "partial", "zero_findings": False}, "go")
        go_fallback = directory / "go-fallback"
        go_fallback.mkdir()
        doc = cbom.scan((FIXTURES / "go").resolve(), "go-zagware", cbom.IMAGE, go_fallback)
        bom = cbom.merge([("go-zagware", doc)], "example", "fixture", "v1", "1" * 40, "", ["go"])
        cbom.validate(bom, Path(os.environ.get("CBOM_SCHEMA_DIR", cbom.ROOT.parent / ".local/cbom/schema")))
        check_positive(bom, {"status": "generated", "zero_findings": False}, "go")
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
        (mixed / "unsupported.lua").write_text('print("hello")\n')
        bom, result = generate(mixed, directory, "mixed")
        check_positive(bom, result, "mixed")
        assert result["status"] == "partial" and result["unsupported_languages"] == ["lua"]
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
        print("mixed languages and nested Go/Rust sources retained; Lua marked unsupported", flush=True)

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
        (unsupported / "main.tcl").write_text("puts hello\n")
        bom, result = generate(unsupported, directory, "unsupported")
        assert bom is None and result["status"] == "unsupported"
        print("negative and unsupported fixtures: distinct outcomes", flush=True)


if __name__ == "__main__":
    main()
