#!/usr/bin/env python3
"""Generate a source-only CycloneDX CBOM with explicit language coverage."""

import argparse
import ast
from collections import Counter
import copy
import datetime
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tokenize
import uuid


ROOT = Path(__file__).resolve().parent
IMAGE = "cncf-cbom:local"
# shortcut: recovery can leave files unscanned; increase limits when runner capacity permits.
RECOVERY_SECONDS = 900
RECOVERY_SCANS = 32
ENGINES = {
    "go": ("CBOMkit", "2.3.0"),
    "go-zagware": ("zagware-scanner", "3.9.1+088da097"),
    "java": ("CBOMkit", "2.3.0"),
    "python": ("CBOMkit", "2.3.0"),
    "notebook-python": ("zagware-scanner", "3.9.1+088da097"),
    "cuda-partial": ("zagware-scanner", "3.9.1+088da097"),
    "powershell-partial": ("PowerShell", "7.7.0"),
    "swift-partial": ("bulwark-scan", "1.0.0+0b5215a8"),
    "cython-python": ("zagware-scanner", "3.9.1+088da097"),
    "lua-partial": ("luaparse", "0.3.1"),
    "perl-partial": ("tree-sitter-perl", "2.1.2"),
    "javascript": ("cdxgen", "13.9.0"),
    "typescript": ("cdxgen", "13.9.0"),
    "rust": ("Rusi", "4.4.0"),
    "csharp": ("Dosai", "5.0.0"),
    "c": ("zagware-scanner", "3.9.1+088da097"),
    "c++": ("zagware-scanner", "3.9.1+088da097"),
    "c/c++": ("zagware-scanner", "3.9.1+088da097"),
    "objective-c++": ("zagware-scanner", "3.9.1+088da097"),
    "kotlin": ("zagware-scanner", "3.9.1+088da097"),
    "shell": ("cncf-shell-cbom", "1"),
    "ruby": ("zagware-scanner", "3.9.1+088da097"),
    "php": ("zagware-scanner", "3.9.1+088da097"),
}
EXTENSIONS = {
    ".go": "go", ".java": "java", ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".rs": "rust", ".c": "c", ".h": "c/c++", ".cc": "c++", ".cpp": "c++",
    ".cxx": "c++", ".hpp": "c++", ".hh": "c++", ".hxx": "c++", ".C": "c++",
    ".cs": "csharp", ".rb": "ruby", ".php": "php",
    ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".swift": "swift",
    ".sh": "shell", ".bash": "shell", ".pl": "perl", ".pm": "perl", ".ex": "elixir",
    ".exs": "elixir", ".erl": "erlang", ".hs": "haskell", ".lua": "lua",
    ".r": "r", ".R": "r", ".vue": "vue", ".svelte": "svelte",
    ".ps1": "powershell", ".psm1": "powershell", ".cu": "cuda", ".cuh": "cuda",
    ".s": "assembly", ".S": "assembly", ".asm": "assembly",
    ".m": "objective-c/matlab", ".mm": "objective-c++", ".groovy": "groovy",
    ".pyx": "cython", ".pxd": "cython", ".pxi": "cython", ".ipynb": "jupyter",
    ".dart": "dart", ".jl": "julia", ".zig": "zig", ".fs": "fsharp", ".fsx": "fsharp",
    ".vb": "visual-basic", ".coffee": "coffeescript", ".clj": "clojure",
    ".cljs": "clojure", ".cljc": "clojure", ".nu": "nushell", ".tcl": "tcl",
    ".f": "fortran", ".f90": "fortran", ".F": "fortran", ".F90": "fortran",
    ".el": "emacs-lisp", ".elm": "elm", ".lean": "lean", ".qml": "qml",
}
EXCLUDED = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__",
            "target", "dist", "build", "test", "tests", "testdata"}
MANIFESTS = {"go.mod", "go.sum", "go.work", "go.work.sum", "pom.xml", "package.json",
             "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
             "pyproject.toml", "requirements.txt", "setup.cfg"}
LIMITATIONS = (
    "Static source evidence only; not runtime use, transitive dependency completeness or PQ readiness. "
    "No builds or dependency installation; Java symbol resolution may be incomplete. "
    "Build variants are not modelled. Test/vendor/build directories, setup.py and symlinks excluded. "
    "CBOMkit uses a source-only index rather than upstream build descriptors. "
    "Rust uses a dependency-free source index, stable syntax backend and host cfg; "
    "macros, feature variants and dependency type resolution may be missed. "
    "C# is source-only; Dosai may report algorithm families rather than exact variants. "
    "Zagware Go, C/C++/Objective-C++, Kotlin, Ruby and PHP use source patterns and may miss unresolved or uncommon APIs. "
    "Shell uses shfmt syntax and recognises selected literal hash and OpenSSL commands; "
    "dynamic commands, sourced files, other tools and crypto APIs may be missed. "
    "Python notebook cells are analyzed individually; other kernels, IPython syntax and cross-cell resolution are not covered. "
    "CUDA receives C/C++ API pattern scanning only; CUDA-specific semantics are not covered. "
    "PowerShell scans selected static hash and AES calls; dynamic commands and other crypto APIs are not covered. "
    "Swift uses selected API patterns; dynamic and unsupported crypto APIs are not covered. "
    "Cython scans only files valid as Python; Cython-specific syntax is not covered. "
    "Lua scans selected literal OpenSSL digest and cipher constructors only. "
    "Perl scans selected fully qualified Digest::SHA, Digest::MD5 and Crypt::CBC calls only. "
    "Unrecognised source extensions and unsupported crypto APIs may be missed."
)


class RecoverableScanError(RuntimeError):
    pass


def source_files(source):
    for directory, dirs, files in os.walk(source, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED
                         and not Path(directory, d).is_symlink())
        for name in sorted(files):
            path = Path(directory, name)
            if not path.is_file() or path.is_symlink():
                continue
            if name == "setup.py":
                continue
            if path.suffix == ".cs" and {"bin", "obj"} & set(path.relative_to(source).parts[:-1]):
                continue
            if name.endswith(("_test.go", ".test.js", ".test.ts", ".spec.js", ".spec.ts")):
                continue
            if path.suffix in EXTENSIONS or name in MANIFESTS:
                yield path


def inventory(source):
    return sorted({EXTENSIONS[path.suffix] for path in source_files(source)
                   if path.suffix in EXTENSIONS})


def chart_with_only_ci_source(source):
    files = [path for path in source_files(source) if path.suffix in EXTENSIONS]
    if not files or any(path.relative_to(source).parts[0] != ".github" for path in files):
        return False
    for directory, dirs, names in os.walk(source, followlinks=False):
        dirs[:] = [d for d in dirs if d not in EXCLUDED and not Path(directory, d).is_symlink()]
        chart = Path(directory, "Chart.yaml")
        if ("Chart.yaml" in names and not chart.is_symlink()
                and chart.relative_to(source).parts[0] != ".github"):
            return True
    return False


def stage_source(source, destination):
    # Do not let scanner auto-configs or symlinks broaden the declared scan surface.
    for path in source_files(source):
        target = destination / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)


def stage_language(source, destination, languages, manifests=()):
    destination.mkdir()
    for path in source_files(source):
        if EXTENSIONS.get(path.suffix) not in languages and path.name not in manifests:
            continue
        target = destination / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)


def stage_flat(source, destination, extension):
    destination.mkdir()
    locations = {}
    for path in source_files(source):
        if path.suffix == extension:
            name = f"source-{len(locations):08d}{extension}"
            shutil.copyfile(path, destination / name)
            locations[name] = path.relative_to(source).as_posix()
    return locations


def stage_cython(source, destination):
    destination.mkdir()
    locations, counts = {}, Counter()
    for path in source_files(source):
        if path.suffix not in (".pyx", ".pxd", ".pxi"):
            continue
        if path.stat().st_size > 1024 * 1024:
            counts["oversized"] += 1
            continue
        try:
            text = path.read_text(encoding="utf-8")
            ast.parse(text)
        except (UnicodeError, SyntaxError, ValueError, RecursionError):
            counts["unsupported-syntax"] += 1
            continue
        name = f"source-{len(locations):08d}.py"
        (destination / name).write_text(text, encoding="utf-8")
        locations[name] = path.relative_to(source).as_posix()
        counts["staged"] += 1
    return locations, counts


def stage_notebooks(source, destination):
    """Extract parseable Python cells only; notebook output is never staged."""
    destination.mkdir()
    locations = {}
    counts = Counter()
    for path in source_files(source):
        if path.suffix != ".ipynb":
            continue
        if path.stat().st_size > 20 * 1024 * 1024:
            raise ValueError("jupyter: notebook exceeds 20 MiB")
        try:
            notebook = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            raise ValueError("jupyter: invalid notebook; raw details withheld") from None
        if not isinstance(notebook, dict) or not isinstance(notebook.get("cells"), list):
            raise ValueError("jupyter: invalid notebook structure")
        metadata = notebook.get("metadata", {})
        if not isinstance(metadata, dict):
            raise ValueError("jupyter: invalid notebook metadata")
        language_info = metadata.get("language_info", {})
        kernel = metadata.get("kernelspec", {})
        if not isinstance(language_info, dict) or not isinstance(kernel, dict):
            raise ValueError("jupyter: invalid notebook kernel metadata")
        language = language_info.get("name", kernel.get("language", ""))
        if not isinstance(language, str):
            raise ValueError("jupyter: invalid notebook language")
        for index, cell in enumerate(notebook["cells"], 1):
            if not isinstance(cell, dict) or cell.get("cell_type") not in ("code", "markdown", "raw"):
                raise ValueError("jupyter: invalid notebook cell")
            if cell["cell_type"] != "code":
                continue
            text = cell.get("source")
            if isinstance(text, list) and all(isinstance(part, str) for part in text):
                text = "".join(text)
            if not isinstance(text, str):
                raise ValueError("jupyter: invalid notebook cell source")
            if not text.strip():
                continue
            if language.lower() != "python":
                counts["other-or-unknown-kernel"] += 1
                continue
            if len(text.encode("utf-8")) > 1024 * 1024:
                counts["oversized-cell"] += 1
                continue
            try:
                ast.parse(text)
            except (SyntaxError, ValueError, RecursionError):
                lines = text.splitlines(keepends=True)
                escaped = {number for number, line in enumerate(lines, 1) if line.startswith("!")}
                try:
                    strings = [token for token in tokenize.generate_tokens(io.StringIO(text).readline)
                               if token.type == tokenize.STRING]
                except (tokenize.TokenError, IndentationError):
                    strings = []
                    escaped = set()
                if any(token.start[0] <= number <= token.end[0]
                       for token in strings for number in escaped):
                    escaped = set()
                if escaped:
                    text = "".join(("\n" if line.endswith("\n") else "") if number in escaped else line
                                   for number, line in enumerate(lines, 1))
                    try:
                        ast.parse(text)
                    except (SyntaxError, ValueError, RecursionError):
                        escaped = set()
                if not escaped:
                    counts["unsupported-syntax"] += 1
                    continue
                counts["shell-escape-cells"] += 1
                counts["shell-escape-lines"] += len(escaped)
            name = f"cell-{len(locations):08d}.py"
            (destination / name).write_text(text, encoding="utf-8")
            locations[name] = f"{path.relative_to(source).as_posix()}#cell-{index}"
            counts["staged-cells"] += 1
    return locations, counts


def notebook_evidence(document, locations):
    for component in document.get("components", []):
        for occurrence in component.get("evidence", {}).get("occurrences", []):
            location = occurrence.get("location", "")
            normalized = location.removeprefix("/src/")
            for name, original in locations.items():
                if normalized == name or normalized.startswith(name + ":"):
                    occurrence["location"] = original + normalized[len(name):]
                    break
            else:
                raise ValueError("jupyter: scanner evidence has an unknown cell")
    return document


def stage_cbomkit(source, destination):
    destination.mkdir()
    for path in source_files(source):
        if path.suffix not in (".go", ".java", ".py"):
            continue
        target = destination / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
    # One index avoids CBOMkit's module-relative filename collisions and skipped loose sources.
    (destination / "go.mod").write_text("module cbom.scan\n\ngo 1.24.0\n")
    (destination / "pom.xml").write_text(
        "<project><modelVersion>4.0.0</modelVersion><groupId>cbom</groupId>"
        "<artifactId>source</artifactId><version>1</version></project>\n")
    (destination / "pyproject.toml").touch()
    (destination / "src").mkdir(exist_ok=True)


def stage_rust(source, destination):
    destination.mkdir()
    files = [path for path in source_files(source) if path.suffix == ".rs"]
    manifest = ('[package]\nname = "cbom-source"\nversion = "0.0.0"\nedition = "2021"\n'
                'autobins = false\nautolib = false\nbuild = false\n')
    for index, path in enumerate(files):
        relative = path.relative_to(source)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        manifest += f'\n[[bin]]\nname = "source-{index}"\npath = {json.dumps(relative.as_posix())}\n'
    # Cargo sees only this index: no upstream dependencies, configs, build scripts or toolchain.
    (destination / "Cargo.toml").write_text(manifest)
    (destination / "Cargo.lock").write_text(
        '# This file is automatically @generated by Cargo.\n'
        '# It is not intended for manual editing.\n'
        'version = 4\n\n[[package]]\nname = "cbom-source"\nversion = "0.0.0"\n')


def rust_document(report):
    """Translate producer evidence, without introducing local crypto detection rules."""
    if (not isinstance(report.get("tool"), dict) or report["tool"].get("version") != "4.4.0"
            or not isinstance(report.get("options"), dict) or report["options"].get("backend") != "stable"
            or not isinstance(report.get("stats"), dict)
            or type(report["stats"].get("file_count")) is not int
            or report["stats"]["file_count"] < 0):
        raise ValueError("rust: invalid or empty source analysis report")
    diagnostics = report.get("diagnostics")
    if not isinstance(diagnostics, list) or any(
            not isinstance(item, dict) or item.get("kind") not in
            ("macro", "module-resolution", "import-resolution", "parse") for item in diagnostics):
        raise RuntimeError("rust: analyzer reported an unknown failure; raw diagnostics withheld")
    if report["stats"]["file_count"] == 0 and not any(item["kind"] == "parse" for item in diagnostics):
        raise ValueError("rust: empty source analysis without parse diagnostics")
    diagnostic_counts = {kind: sum(item["kind"] == kind for item in diagnostics)
                         for kind in ("macro", "module-resolution", "import-resolution", "parse")
                         if any(item["kind"] == kind for item in diagnostics)}
    crypto = report.get("crypto")
    if crypto is None and all(report["stats"].get(key) == 0 for key in (
            "crypto_library_count", "crypto_component_count", "crypto_material_count")):
        crypto = {"components": [], "materials": []}
    if (not isinstance(crypto, dict) or not isinstance(crypto.get("components"), list)
            or not isinstance(crypto.get("materials"), list)):
        raise ValueError("rust: invalid crypto evidence")
    components = []
    for section, asset_type in (("components", "algorithm"), ("materials", "related-crypto-material")):
        for item in crypto[section]:
            if not isinstance(item, dict):
                raise ValueError("rust: invalid crypto asset")
            position = item.get("position")
            if (not isinstance(item.get("id"), str) or not item["id"]
                    or not isinstance(item.get("kind"), str)
                    or not isinstance(position, dict)
                    or not isinstance(position.get("filename"), str)
                    or not isinstance(position.get("line"), int)
                    or not isinstance(position.get("column"), int)):
                raise ValueError("rust: invalid crypto asset identity or source position")
            properties = {"assetType": asset_type}
            if asset_type == "related-crypto-material":
                properties["relatedCryptoMaterialProperties"] = {"type": "unknown"}
            component = {
                "type": "cryptographic-asset", "bom-ref": item["id"],
                "name": item.get("algorithm") or item.get("name") or item["kind"],
                "cryptoProperties": properties,
                "evidence": {"occurrences": [{
                    "location": position["filename"], "line": position["line"],
                    "offset": position["column"],
                }]},
                "properties": [{"name": "rusi:crypto:" + key, "value": str(item[key])}
                               for key in ("kind", "provider", "operation", "symbol", "function")
                               if key in item],
            }
            components.append(component)
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"properties": [{"name": "cncf:cbom:rustDiagnosticCounts",
                                         "value": json.dumps(diagnostic_counts)},
                                        {"name": "cncf:cbom:rustAnalyzedFiles",
                                         "value": str(report["stats"]["file_count"])}]},
            "components": components}


def dosai_evidence(document):
    if not isinstance(document.get("components"), list):
        raise ValueError("csharp: invalid component collection")
    for component in document["components"]:
        if not isinstance(component, dict) or not isinstance(component.get("properties", []), list):
            raise ValueError("csharp: invalid component properties")
        for prop in component.get("properties", []):
            if not isinstance(prop, dict) or not isinstance(prop.get("value"), str):
                raise ValueError("csharp: invalid source property")
            if prop.get("name") == "dosai:location":
                match = re.fullmatch(r"(.+):([0-9]+):([0-9]+)", prop["value"])
                if not match:
                    raise ValueError("csharp: invalid source location")
                component["evidence"] = {"occurrences": [{
                    "location": match[1], "line": int(match[2]), "offset": int(match[3]),
                }]}
    return document


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def crypto_asset_count(components):
    return sum((component["type"] == "cryptographic-asset") +
               crypto_asset_count(component.get("components", []))
               for component in components)


def validate(bom, schema_dir):
    from jsonschema import Draft7Validator
    from jsonschema.exceptions import ValidationError
    from referencing import Registry, Resource

    registry = Registry()
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        schema = json.loads((schema_dir / name).read_text())
        resource = Resource.from_contents(schema)
        registry = registry.with_resource(schema["$id"], resource)
        registry = registry.with_resource("http://cyclonedx.org/schema/" + name, resource)
    schema = json.loads((schema_dir / "bom-1.6.schema.json").read_text())
    try:
        Draft7Validator(schema, registry=registry).validate(bom)
    except ValidationError as error:
        raise ValueError(f"CycloneDX validation failed at {list(error.absolute_path)}") from None
    refs = []

    def collect(value):
        if isinstance(value, dict):
            if "bom-ref" in value:
                refs.append(value["bom-ref"])
            for child in value.values():
                collect(child)
        elif isinstance(value, list):
            for child in value:
                collect(child)
    collect(bom)
    if len(refs) != len(set(refs)):
        raise ValueError("duplicate bom-ref")
    defined = set(refs)
    for dependency in bom.get("dependencies", []):
        for ref in [dependency["ref"], *dependency.get("dependsOn", []),
                    *dependency.get("provides", [])]:
            if ref not in defined:
                raise ValueError("dangling dependency reference")
    for vulnerability in bom.get("vulnerabilities", []):
        for affected in vulnerability.get("affects", []):
            if affected["ref"] not in defined:
                raise ValueError("dangling vulnerability reference")
    def check_crypto_refs(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key in ("algorithmRef", "signatureAlgorithmRef", "subjectPublicKeyRef") and child not in defined:
                    raise ValueError("dangling cryptographic reference")
                check_crypto_refs(child)
        elif isinstance(value, list):
            for child in value:
                check_crypto_refs(child)
    check_crypto_refs(bom)
    if re.search(r"-----BEGIN (?:[A-Z ]*PRIVATE KEY|[A-Z ]*SECRET)", json.dumps(bom)):
        raise ValueError("scanner output contains private key or secret material")


def reconcile_metadata_components(document):
    """Combine cdxgen's overlapping package and nested metadata definitions."""
    components = document.get("components", [])
    metadata = document.get("metadata", {})
    if not isinstance(metadata, dict) or not isinstance(metadata.get("component", {}), dict):
        raise ValueError("javascript: invalid producer metadata")
    nested = metadata.get("component", {}).get("components", [])
    if (not isinstance(components, list) or not isinstance(nested, list)
            or any(not isinstance(item, dict) or
                   ("bom-ref" in item and (not isinstance(item["bom-ref"], str) or not item["bom-ref"]))
                   for item in components + nested)):
        raise ValueError("javascript: invalid producer component collection")
    by_ref = {item["bom-ref"]: item for item in components if "bom-ref" in item}
    if len(by_ref) != sum("bom-ref" in item for item in components):
        raise ValueError("javascript: duplicate producer bom-ref")
    matched = set()

    def combine(target, extra):
        for key, value in extra.items():
            if key not in target:
                target[key] = value
            elif target[key] == value:
                continue
            elif isinstance(target[key], dict) and isinstance(value, dict):
                combine(target[key], value)
            elif isinstance(target[key], list) and isinstance(value, list):
                target[key].extend(item for item in value if item not in target[key])
            else:
                raise ValueError("javascript: conflicting duplicate component metadata")

    for index, item in enumerate(nested):
        ref = item.get("bom-ref")
        if ref not in by_ref:
            continue
        if ref in matched:
            raise ValueError("javascript: duplicate producer bom-ref")
        matched.add(ref)
        canonical = by_ref[ref]
        if (not isinstance(canonical.get("purl"), str) or not canonical["purl"]
                or canonical["purl"] != item.get("purl")):
            raise ValueError("javascript: conflicting duplicate component identity")
        alternate = item.get("type")
        if alternate != canonical.get("type"):
            if (alternate, canonical.get("type")) not in (("application", "library"),
                                                           ("library", "application")):
                raise ValueError("javascript: conflicting duplicate component type")
            if not isinstance(canonical.get("properties", []), list):
                raise ValueError("javascript: invalid duplicate component properties")
            item.pop("type")
            canonical.setdefault("properties", []).append(
                {"name": "cncf:cbom:producerAlternateType", "value": alternate})
        combine(canonical, item)
        nested[index] = canonical
    document["components"] = [item for item in components if item.get("bom-ref") not in matched]


def merge(documents, owner, repo, tag, commit, project, detected, recovery=None):
    """Keep each producer's graph intact, namespacing refs across producers."""
    root_ref = "repository"
    components, root_components, dependencies, tools, vulnerabilities = [], [], {}, [], []
    rust_diagnostics = {}
    shell_unresolved = 0
    shell_counts = None
    rust_analyzed_files = None
    powershell_counts = None
    swift_counts = None
    lua_counts = None
    perl_counts = None
    zagware_c_counts = None
    for index, (language, document) in enumerate(documents):
        if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.6":
            raise ValueError(f"{language}: expected CycloneDX 1.6")
        document = copy.deepcopy(document)
        if language == "javascript":
            reconcile_metadata_components(document)
        if language == "rust":
            for prop in document.get("metadata", {}).get("properties", []):
                if prop.get("name") == "cncf:cbom:rustDiagnosticCounts":
                    rust_diagnostics = json.loads(prop["value"])
                elif prop.get("name") == "cncf:cbom:rustAnalyzedFiles":
                    rust_analyzed_files = int(prop["value"])
        if language == "shell":
            props = {p["name"]: p["value"] for p in document.get("metadata", {}).get("properties", [])}
            shell_unresolved = int(props["cncf:cbom:shellUnresolvedCommands"])
            shell_categories = json.loads(props["cncf:cbom:shellUnresolvedCategories"])
            shell_counts = json.loads(props["cncf:cbom:shellFileCounts"])
            if (not isinstance(shell_categories, dict) or any(
                    key not in {"dynamic-command", "source", "eval", "openssl", "other-crypto-tool"}
                    or type(value) is not int or value < 0 for key, value in shell_categories.items())
                    or sum(shell_categories.values()) != shell_unresolved):
                raise ValueError("shell: invalid unresolved-command counts")
            if (not isinstance(shell_counts, dict) or set(shell_counts) != {"scanned", "parse-error"}
                    or any(type(value) is not int or value < 0 for value in shell_counts.values())
                    or not shell_counts["scanned"]):
                raise ValueError("shell: invalid file counts")
        if language == "c":
            props = {p["name"]: p["value"] for p in document.get("metadata", {}).get("properties", [])}
            if "cncf:cbom:zagwareCFileCounts" in props:
                zagware_c_counts = json.loads(props["cncf:cbom:zagwareCFileCounts"])
                if (not isinstance(zagware_c_counts, dict)
                        or set(zagware_c_counts) != {"scanned", "too-large", "languages"}
                        or any(type(zagware_c_counts[key]) is not int or zagware_c_counts[key] < 0
                               for key in ("scanned", "too-large"))
                        or not isinstance(zagware_c_counts["languages"], dict)
                        or any(key not in {"c", "c++", "c/c++", "objective-c++", "objective-c/matlab"}
                               or not isinstance(counts, dict) or set(counts) != {"scanned", "too-large"}
                               or any(type(value) is not int or value < 0 for value in counts.values())
                               for key, counts in zagware_c_counts["languages"].items())
                        or any(sum(counts[key] for counts in zagware_c_counts["languages"].values())
                               != zagware_c_counts[key] for key in ("scanned", "too-large"))
                        or not zagware_c_counts["scanned"] or not zagware_c_counts["too-large"]):
                    raise ValueError("c: invalid file counts")
        if language == "powershell-partial":
            props = {p["name"]: p["value"] for p in document.get("metadata", {}).get("properties", [])}
            powershell_counts = json.loads(props["cncf:cbom:powershellFileCounts"])
            if (not isinstance(powershell_counts, dict)
                    or set(powershell_counts) != {"scanned", "parse-error", "too-large"}
                    or any(type(value) is not int or value < 0 for value in powershell_counts.values())):
                raise ValueError("powershell: invalid file counts")
        if language == "swift-partial":
            props = {p["name"]: p["value"] for p in document.get("metadata", {}).get("properties", [])}
            swift_counts = json.loads(props["cncf:cbom:swiftFileCounts"])
            if (not isinstance(swift_counts, dict) or set(swift_counts) != {"scanned", "unscanned"}
                    or any(type(value) is not int or value < 0 for value in swift_counts.values())):
                raise ValueError("swift: invalid file counts")
        if language == "lua-partial":
            props = {p["name"]: p["value"] for p in document.get("metadata", {}).get("properties", [])}
            lua_counts = json.loads(props["cncf:cbom:luaFileCounts"])
            if (not isinstance(lua_counts, dict) or set(lua_counts) != {"scanned", "parse-error", "too-large"}
                    or any(type(value) is not int or value < 0 for value in lua_counts.values())):
                raise ValueError("lua: invalid file counts")
        if language == "perl-partial":
            props = {p["name"]: p["value"] for p in document.get("metadata", {}).get("properties", [])}
            perl_counts = json.loads(props["cncf:cbom:perlFileCounts"])
            if (not isinstance(perl_counts, dict) or set(perl_counts) != {"scanned", "parse-error", "too-large"}
                    or any(type(value) is not int or value < 0 for value in perl_counts.values())):
                raise ValueError("perl: invalid file counts")
        mapping = {}

        def find_refs(value):
            if isinstance(value, dict):
                if "bom-ref" in value:
                    old = value["bom-ref"]
                    if old in mapping:
                        raise ValueError(f"{language}: duplicate producer bom-ref")
                    mapping[old] = language + (f":part-{index}:" if recovery and language in recovery else ":") + old
                for child in value.values():
                    find_refs(child)
            elif isinstance(value, list):
                for child in value:
                    find_refs(child)
        find_refs(document.get("components", []))
        find_refs(document.get("vulnerabilities", []))
        find_refs(document.get("metadata", {}).get("component", {}).get("components", []))
        parent_ref = document.get("metadata", {}).get("component", {}).get("bom-ref")
        if parent_ref:
            if parent_ref in mapping:
                root = dependencies.setdefault(root_ref, {"ref": root_ref})
                root["dependsOn"] = sorted(set(root.get("dependsOn", []) + [mapping[parent_ref]]))
            else:
                mapping[parent_ref] = root_ref

        def rewrite(value):
            if isinstance(value, str):
                return mapping.get(value, value[5:] if value.startswith("/src/") else value)
            if isinstance(value, list):
                return [rewrite(child) for child in value]
            if isinstance(value, dict):
                rewritten = {key: rewrite(child) for key, child in value.items()}
                material = rewritten.get("relatedCryptoMaterialProperties")
                if isinstance(material, dict):
                    material.pop("value", None)
                return rewritten
            return value
        document = rewrite(document)
        for component in document.get("components", []):
            components.append(component)
        root_components.extend(document.get("metadata", {}).get("component", {}).get("components", []))
        vulnerabilities.extend(document.get("vulnerabilities", []))
        for dependency in document.get("dependencies", []):
            entry = dependencies.setdefault(dependency["ref"], {"ref": dependency["ref"]})
            for relation in ("dependsOn", "provides"):
                if relation in dependency:
                    entry[relation] = sorted(set(entry.get(relation, []) + dependency[relation]))
        engine, version = ENGINES[language]
        tool = {"type": "application", "name": engine, "version": version}
        if tool not in tools:
            tools.append(tool)
        if language == "shell":
            tool = {"type": "application", "name": "shfmt", "version": "3.15.0"}
            if tool not in tools:
                tools.append(tool)
    scanned = sorted({language for key, _ in documents
                      for language in (["javascript", "typescript"] if key == "javascript"
                                       else ["c", "c++", "c/c++", "objective-c++"] if key == "c"
                                       else ["go"] if key == "go-zagware" else [key]) if language in detected
                      and not (key == "rust" and rust_analyzed_files == 0)})
    unscanned = ["rust"] if "rust" in detected and rust_analyzed_files == 0 else []
    if zagware_c_counts:
        unscanned.extend(language for language, counts in zagware_c_counts["languages"].items()
                         if language in scanned and counts["scanned"] == 0)
        scanned = [language for language in scanned if language not in unscanned]
    if recovery:
        unscanned.extend(language for info in recovery.values()
                         for language, counts in info["languages"].items()
                         if counts["scanned"] == 0 and language not in unscanned)
        scanned = [language for language in scanned if language not in unscanned]
    unsupported = sorted(set(detected) - set(scanned) - set(unscanned))
    properties = {
        "cncf:cbom:coverage": "partial" if unsupported or rust_diagnostics or recovery or shell_unresolved or (shell_counts and shell_counts["parse-error"]) or zagware_c_counts else "source-only",
        "cncf:cbom:detectedLanguages": json.dumps(detected),
        "cncf:cbom:scannedLanguages": json.dumps(scanned),
        "cncf:cbom:unsupportedLanguages": json.dumps(unsupported),
        "cncf:cbom:commit": commit,
        "cncf:cbom:limitations": LIMITATIONS,
        "cncf:cbom:scannerImage": IMAGE,
    }
    if rust_diagnostics:
        properties["cncf:cbom:rustDiagnosticCounts"] = json.dumps(rust_diagnostics, sort_keys=True)
    if shell_unresolved:
        properties["cncf:cbom:shellUnresolvedCommands"] = str(shell_unresolved)
        properties["cncf:cbom:shellUnresolvedCategories"] = json.dumps(shell_categories, sort_keys=True)
    if shell_counts is not None:
        properties["cncf:cbom:shellFileCounts"] = json.dumps(shell_counts, sort_keys=True)
    if rust_analyzed_files is not None:
        properties["cncf:cbom:rustAnalyzedFiles"] = str(rust_analyzed_files)
    if powershell_counts is not None:
        properties["cncf:cbom:powershellFileCounts"] = json.dumps(powershell_counts, sort_keys=True)
    if swift_counts is not None:
        properties["cncf:cbom:swiftFileCounts"] = json.dumps(swift_counts, sort_keys=True)
    if lua_counts is not None:
        properties["cncf:cbom:luaFileCounts"] = json.dumps(lua_counts, sort_keys=True)
    if perl_counts is not None:
        properties["cncf:cbom:perlFileCounts"] = json.dumps(perl_counts, sort_keys=True)
    if zagware_c_counts is not None:
        properties["cncf:cbom:zagwareCFileCounts"] = json.dumps(zagware_c_counts, sort_keys=True)
    if unscanned:
        properties["cncf:cbom:unscannedLanguages"] = json.dumps(unscanned)
    if recovery:
        properties["cncf:cbom:partitionedScans"] = json.dumps(recovery, sort_keys=True)
    component = {
        "type": "application", "bom-ref": root_ref, "name": f"{owner}/{repo}",
        "version": tag,
        "externalReferences": [
            {"type": "vcs", "url": f"https://github.com/{owner}/{repo}/tree/{commit}"}],
    }
    if root_components:
        component["components"] = root_components
    metadata = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "component": component, "tools": {"components": tools},
        "properties": [{"name": key, "value": value} for key, value in properties.items()],
    }
    if project:
        metadata["supplier"] = {"name": project}
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
        "metadata": metadata, "components": components,
        "dependencies": list(dependencies.values()),
    }
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities
    return bom


def scan(source, language, image_id, output, timeout=600):
    command = [
        "docker", "run", "--rm", "--name", "cbom-" + uuid.uuid4().hex,
        "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--pids-limit=256",
        "--memory=6g", "--cpus=2", "--user", f"{os.getuid()}:{os.getgid()}",
        "--tmpfs", "/tmp:rw,exec,nosuid,size=2g,mode=1777",
        "--mount", f"type=bind,src={source},dst=/src,readonly",
        "--mount", f"type=bind,src={output},dst=/out",
        "--workdir", "/tmp", "-e", "HOME=/tmp", "-e", "GOTOOLCHAIN=local",
        "-e", "CGO_ENABLED=0", "-e", "GOPROXY=off", "-e", "GOSUMDB=off",
        "-e", "CARGO_HOME=/tmp/cargo", "-e", "CARGO_NET_OFFLINE=true",
    ]
    if language == "javascript":
        command += [
            "-e", "FETCH_LICENSE=false",
            "-e", "CDXGEN_NO_PROGRESS=true", "--entrypoint", "/usr/local/bin/cdxgen",
            image_id, "-t", "js", "-t", "ts", "--include-crypto", "--evidence", "--deep",
            "--no-install-deps", "--fail-on-error", "--spec-version", "1.6",
            "--reachables-slices-file", "/out/reachables.json",
            "--usages-slices-file", "/out/usages.json",
            "--no-include-formulation", "--exclude", "**/tests/**",
            "--exclude", "**/test/**", "--exclude", "**/testdata/**",
            "-o", "/out/cbom.json", "/src",
        ]
    elif language == "rust":
        command += [
            "--entrypoint", "/usr/local/bin/rusi", image_id, "cryptos", "--dir", "/src",
            "--backend", "stable", "--callgraph", "none", "--dataflow", "none",
            "--out", "/out/rusi.json",
        ]
    elif language == "csharp":
        command += [
            "--entrypoint", "/usr/local/bin/dosai", image_id, "crypto", "--path", "/src",
            "--format", "cyclonedx", "--o", "/out/cbom.json",
        ]
    elif language == "shell":
        command += ["--entrypoint", "/usr/bin/python3.11", image_id, "/opt/shell-cbom.py"]
    elif language == "powershell-partial":
        command += ["--entrypoint", "/opt/powershell/pwsh", image_id, "-NoProfile",
                    "-NonInteractive", "-File", "/opt/powershell-cbom.ps1"]
    elif language == "swift-partial":
        command += ["--entrypoint", "/usr/bin/python3.11", image_id, "/opt/swift-cbom.py"]
    elif language == "lua-partial":
        command += ["--entrypoint", "/opt/node/bin/node", image_id, "/opt/lua-cbom.js"]
    elif language == "perl-partial":
        command += ["--entrypoint", "/usr/bin/python3.11", image_id, "/opt/perl-cbom.py"]
    elif language in ("go-zagware", "notebook-python", "cython-python", "cuda-partial", "c", "kotlin", "ruby", "php"):
        command += [
            "--entrypoint", "/usr/bin/python3.11", image_id,
            "/opt/zagware-cbom.py", {"go-zagware": "go", "notebook-python": "python", "cython-python": "python",
                                      "cuda-partial": "cuda", "kotlin": "jvm"}.get(language, language),
        ]
    else:
        command += [
            "-e", "GITHUB_WORKSPACE=/src", "-e", "CBOMKIT_OUTPUT_DIR=/out",
            "-e", f"CBOMKIT_LANGUAGES={language}",
            "-e", "CBOMKIT_GENERATE_MODULE_CBOMS=false",
            "-e", "CBOMKIT_JAVA_REQUIRE_BUILD=false",
            "-e", "CBOMKIT_WRITE_EMPTY_CBOMS=true",
            "-e", "CBOMKIT_EXCLUDE=(^|/)(test|tests|testdata|vendor|node_modules|build|dist|target)/|_test\\.go$",
            "--entrypoint", "java", image_id, "-Duser.home=/tmp",
            "-Xmx5g" if language == "python" else "-Xmx4g",
            "-jar", "/cbomkit-action/CBOMkit-action.jar",
        ]
    # Scanner logs can contain source literals; never publish them or stream them to CI.
    with tempfile.TemporaryFile() as logs:
        process = subprocess.Popen(command, stdout=logs, stderr=logs)
        try:
            status = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", command[4]], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            process.wait()
            raise RecoverableScanError(f"{language}: scan timed out after {timeout} seconds") from None
        if language == "javascript":
            logs.seek(0)
            for line in logs:
                if re.match(rb"(WARN: atom exited with status|atom reported a failure|"
                            rb"Unable to generate (reachables|usages) slice)", line):
                    raise RecoverableScanError(f"{language}: source analyzer failed; raw logs withheld")
        if status and language in ("go", "java", "python"):
            logs.seek(0)
            if any(b"java.lang.OutOfMemoryError" in line for line in logs):
                raise RecoverableScanError(f"{language}: scanner ran out of Java heap; raw logs withheld")
            logs.seek(0)
            if language == "python" and any(b"com.sonar.sslr.api.RecognitionException" in line for line in logs):
                raise RecoverableScanError("python: source parser failed; raw logs withheld")
    if status:
        if language in ("go-zagware", "notebook-python", "cython-python", "cuda-partial", "c", "kotlin", "ruby", "php"):
            stats_path = output / "zagware-stats.json"
            if stats_path.is_file():
                stats = json.loads(stats_path.read_text())
                missing = stats.get("not_inspected", [])
                if missing:
                    raise RuntimeError(f"{language}: {len(missing)} source files not inspected; raw details withheld")
        if status in (1, 137) and language in ("java", "python", "javascript", "csharp"):
            raise RecoverableScanError(f"{language}: scanner exited {status}; raw logs withheld")
        raise RuntimeError(f"{language}: scanner exited {status}; raw logs withheld")
    path = output / ("rusi.json" if language == "rust" else "cbom.json")
    if not path.is_file():
        raise RuntimeError(f"{language}: scanner produced no CBOM")
    if language == "javascript":
        for name, kind in (("reachables.json", list), ("usages.json", dict)):
            path_to_slice = output / name
            if not path_to_slice.is_file() or not isinstance(json.loads(path_to_slice.read_text()), kind):
                raise RecoverableScanError(f"{language}: source analysis did not produce {name}")
    document = json.loads(path.read_text())
    if not isinstance(document, dict):
        raise ValueError(f"{language}: scanner output must be an object")
    if language == "c":
        stats = json.loads((output / "zagware-stats.json").read_text())
        missing = stats.get("not_inspected", [])
        if missing:
            if (not isinstance(missing, list)
                    or any(not isinstance(item, list) or len(item) != 2 or item[1] != "too-large"
                           for item in missing)
                    or type(stats.get("files_seen")) is not int or stats["files_seen"] <= len(missing)):
                raise ValueError("c: invalid uninspected file statistics")
            paths = {str(item.relative_to(source)): EXTENSIONS[item.suffix] for item in source_files(source)
                     if EXTENSIONS.get(item.suffix) in {"c", "c++", "c/c++", "objective-c++", "objective-c/matlab"}}
            missed_paths = [item[0] for item in missing]
            if (len(paths) != stats["files_seen"] or any(not isinstance(item, str) or item not in paths
                                                         for item in missed_paths)
                    or len(set(missed_paths)) != len(missed_paths)):
                raise ValueError("c: invalid uninspected file statistics")
            missed = set(missed_paths)
            languages = {}
            for name, kind in paths.items():
                counts = languages.setdefault(kind, {"scanned": 0, "too-large": 0})
                counts["too-large" if name in missed else "scanned"] += 1
            counts = {"scanned": stats["files_seen"] - len(missing), "too-large": len(missing),
                      "languages": languages}
            document.setdefault("metadata", {}).setdefault("properties", []).append({
                "name": "cncf:cbom:zagwareCFileCounts", "value": json.dumps(counts, sort_keys=True)})
    if language == "rust":
        return rust_document(document)
    if language == "csharp":
        return dosai_evidence(document)
    return document


def scan_partitions(source, language, image_id, directory):
    """Retry a failed scan in bounded source partitions, retaining explicit coverage gaps."""
    languages = {"javascript": {"javascript", "typescript"}, "go": {"go"}, "java": {"java"},
                 "python": {"python"}, "csharp": {"csharp"}}
    files = [path for path in source_files(source) if EXTENSIONS.get(path.suffix) in languages[language]]
    if not files:
        raise RuntimeError(f"{language}: no source files available for recovery")
    mid = len(files) // 2
    pending = [files[mid:], files[:mid]] if mid else [files]
    documents = []
    counts = Counter(EXTENSIONS[path.suffix] for path in files)
    analyzed = Counter()
    attempts = 0
    deadline = time.monotonic() + RECOVERY_SECONDS
    while pending and attempts < RECOVERY_SCANS and time.monotonic() < deadline:
        batch = pending.pop()
        attempts += 1
        with tempfile.TemporaryDirectory(prefix="partition-", dir=directory) as work:
            root = Path(work)
            staged = root / "source"
            staged.mkdir()
            for path in batch:
                target = staged / path.relative_to(source)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
            if language in ("go", "java", "python"):
                index = root / "index"
                stage_cbomkit(staged, index)
                staged = index
            output = root / "output"
            output.mkdir()
            timeout = max(1, min(120, int(deadline - time.monotonic())))
            try:
                documents.append((language, scan(staged, language, image_id, output, timeout=timeout)))
                analyzed.update(EXTENSIONS[path.suffix] for path in batch)
            except RecoverableScanError:
                if len(batch) > 1:
                    mid = len(batch) // 2
                    pending.extend((batch[mid:], batch[:mid]))
    if not documents:
        raise RuntimeError(f"{language}: recovery could not analyze any source files "
                           f"after {attempts} attempts ({len(files)} files unscanned)")
    return documents, {
        "scanned": sum(analyzed.values()), "unscanned": len(files) - sum(analyzed.values()),
        "attempts": attempts,
        "languages": {key: {"scanned": analyzed[key], "unscanned": count - analyzed[key]}
                      for key, count in sorted(counts.items())},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--project", default="")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve() == args.result.resolve():
        parser.error("output and result must be different files")
    result = {"status": "failed", "uploaded": 0}
    try:
        if not re.fullmatch(r"[a-zA-Z0-9-]+", args.owner) or not re.fullmatch(
                r"[a-zA-Z0-9_.-]+", args.repo):
            raise ValueError("invalid owner/repo")
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.commit):
            raise ValueError("expected full resolved commit SHA")
        source = args.source.resolve(strict=True)
        if not source.is_dir() or "," in str(source):
            raise ValueError("invalid source directory")
        if args.output.exists():
            raise ValueError("output already exists; use a fresh destination")
        detected = inventory(source)
        result.update(detected_languages=detected,
                      unsupported_languages=sorted(set(detected) - ENGINES.keys()))
        if not detected:
            result.update(status="skipped", reason="no recognized source files")
            return 0
        if chart_with_only_ci_source(source):
            result.update(status="skipped", reason="chart repository with only CI source files")
            return 0
        selected = sorted(set(detected) & ENGINES.keys())
        if "jupyter" in detected:
            selected.append("notebook-python")
        if "cuda" in detected:
            selected.append("cuda-partial")
        if "powershell" in detected:
            selected.append("powershell-partial")
        if "swift" in detected:
            selected.append("swift-partial")
        if "cython" in detected:
            selected.append("cython-python")
        if "lua" in detected:
            selected.append("lua-partial")
        if "perl" in detected:
            selected.append("perl-partial")
        if "objective-c/matlab" in detected and "c" not in selected:
            selected.append("c")
        if set(selected) & {"c++", "c/c++", "objective-c++"}:
            selected = [language for language in selected if language not in ("c++", "c/c++", "objective-c++")]
            if "c" not in selected:
                selected.append("c")
        if "typescript" in selected:
            selected.remove("typescript")
            if "javascript" not in selected:
                selected.append("javascript")
        if not selected:
            result["status"] = "unsupported"
            print("::warning::No supported source languages; no CBOM generated", file=sys.stderr)
            return 0
        documents = []
        recovery = {}
        with tempfile.TemporaryDirectory(prefix="cbom-") as work:
            staged = Path(work, "source")
            staged.mkdir()
            stage_source(source, staged)
            notebook_locations, notebook_counts = {}, Counter()
            notebook_source = Path(work, "notebook-source")
            if "notebook-python" in selected:
                notebook_locations, notebook_counts = stage_notebooks(staged, notebook_source)
                if not notebook_locations:
                    selected.remove("notebook-python")
                result["notebook_cells"] = dict(notebook_counts)
            cython_source = Path(work, "cython-source")
            cython_locations, cython_counts = {}, Counter()
            if "cython-python" in selected:
                cython_locations, cython_counts = stage_cython(staged, cython_source)
                if not cython_locations:
                    selected.remove("cython-python")
                result["cython_files"] = dict(cython_counts)
            if not selected:
                result["status"] = "unsupported"
                print("::warning::No supported source languages; no CBOM generated", file=sys.stderr)
                return 0
            image_id = subprocess.check_output(
                ["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"], text=True).strip()
            cbomkit_source = Path(work, "cbomkit-source")
            stage_cbomkit(staged, cbomkit_source)
            rust_source = Path(work, "rust-source")
            if "rust" in selected:
                stage_rust(staged, rust_source)
            javascript_source = Path(work, "javascript-source")
            if "javascript" in selected:
                stage_language(staged, javascript_source, {"javascript", "typescript"},
                               {"package.json", "package-lock.json", "npm-shrinkwrap.json",
                                "yarn.lock", "pnpm-lock.yaml"})
            csharp_source = Path(work, "csharp-source")
            if "csharp" in selected:
                stage_language(staged, csharp_source, {"csharp"})
            go_source = Path(work, "go-source")
            if "go" in selected:
                stage_language(staged, go_source, {"go"})
            swift_source = Path(work, "swift-source")
            swift_locations = stage_flat(staged, swift_source, ".swift") if "swift-partial" in selected else {}
            lua_source = Path(work, "lua-source")
            lua_locations = stage_flat(staged, lua_source, ".lua") if "lua-partial" in selected else {}
            zagware_sources = {}
            for language, languages in (("c", {"c", "c++", "c/c++", "objective-c++", "objective-c/matlab"}),
                                        ("cuda-partial", {"cuda", "c/c++", "c++"}),
                                        ("powershell-partial", {"powershell"}),
                                        ("perl-partial", {"perl"}),
                                        ("kotlin", {"kotlin"}), ("shell", {"shell"}),
                                        ("ruby", {"ruby"}), ("php", {"php"})):
                if language in selected:
                    zagware_sources[language] = Path(work, language + "-source")
                    stage_language(staged, zagware_sources[language], languages)
            for language in selected:
                output = Path(work, language)
                output.mkdir()
                scan_source = (rust_source if language == "rust" else
                               notebook_source if language == "notebook-python" else
                               cython_source if language == "cython-python" else
                               javascript_source if language == "javascript" else
                               csharp_source if language == "csharp" else
                               swift_source if language == "swift-partial" else
                               lua_source if language == "lua-partial" else
                               zagware_sources.get(language, cbomkit_source))
                try:
                    document = scan(scan_source, language, image_id, output)
                    if language == "notebook-python":
                        document = notebook_evidence(document, notebook_locations)
                        notebook_counts["scanned-cells"] = notebook_counts.pop("staged-cells")
                        result["notebook_cells"] = dict(notebook_counts)
                    if language == "swift-partial":
                        document = notebook_evidence(document, swift_locations)
                    if language == "lua-partial":
                        document = notebook_evidence(document, lua_locations)
                    if language == "cython-python":
                        document = notebook_evidence(document, cython_locations)
                        cython_counts["scanned"] = cython_counts.pop("staged")
                        result["cython_files"] = dict(cython_counts)
                    documents.append((language, document))
                except RecoverableScanError as error:
                    if language == "go":
                        print(f"::warning::{error}; retrying with Zagware Go scanner", file=sys.stderr)
                        documents.append(("go-zagware", scan(go_source, "go-zagware", image_id, output)))
                        continue
                    if language not in ("go", "java", "python", "javascript", "csharp"):
                        raise
                    print(f"::warning::{error}; retrying source partitions", file=sys.stderr)
                    parts, info = scan_partitions(staged, language, image_id, Path(work))
                    documents.extend(parts)
                    info["reason"] = str(error)
                    recovery[language] = info
                    print(f"::warning::{language}: partitioned scan analyzed {info['scanned']} files; "
                          f"{info['unscanned']} files unscanned", file=sys.stderr)
        bom = merge(documents, args.owner, args.repo, args.tag, args.commit,
                    args.project, detected, recovery)
        if "jupyter" in detected:
            result["notebook_cells"] = dict(notebook_counts)
            bom["metadata"]["properties"].append({
                "name": "cncf:cbom:notebookCellCounts",
                "value": json.dumps(notebook_counts, sort_keys=True)})
        if "cython" in detected:
            bom["metadata"]["properties"].append({
                "name": "cncf:cbom:cythonFileCounts",
                "value": json.dumps(cython_counts, sort_keys=True)})
        bom["metadata"]["properties"].append({"name": "cncf:cbom:scannerImageID", "value": image_id})
        schema_dir = Path(os.environ.get("CBOM_SCHEMA_DIR", ROOT.parent / ".local/cbom/schema"))
        validate(bom, schema_dir)
        count = crypto_asset_count(bom["components"] + [bom["metadata"]["component"]])
        coverage = next(p["value"] for p in bom["metadata"]["properties"]
                        if p["name"] == "cncf:cbom:coverage")
        unscanned = next((json.loads(p["value"]) for p in bom["metadata"]["properties"]
                          if p["name"] == "cncf:cbom:unscannedLanguages"), [])
        if unscanned:
            result["unscanned_languages"] = unscanned
        if recovery:
            result["partitioned_scans"] = recovery
        shell_counts = next((json.loads(p["value"]) for p in bom["metadata"]["properties"]
                             if p["name"] == "cncf:cbom:shellFileCounts"), None)
        if shell_counts is not None:
            result["shell_files"] = shell_counts
        zagware_c_counts = next((json.loads(p["value"]) for p in bom["metadata"]["properties"]
                                 if p["name"] == "cncf:cbom:zagwareCFileCounts"), None)
        if zagware_c_counts:
            result["zagware_c_files"] = zagware_c_counts
        result.update(status="partial" if coverage == "partial" else "generated",
                      crypto_assets=count, zero_findings=None if not count and coverage == "partial" else count == 0)
        write_json(args.output, bom)
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        result["error"] = str(error)
        print(f"::error::CBOM generation failed: {error}", file=sys.stderr)
        return 1
    finally:
        write_json(args.result, result)


if __name__ == "__main__":
    sys.exit(main())
