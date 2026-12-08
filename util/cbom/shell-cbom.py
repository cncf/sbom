#!/usr/bin/env python3
"""Inventory selected literal crypto commands without executing shell source."""

import json
import os
from collections import Counter
from pathlib import Path
import re
import subprocess


ROOT = Path("/src")
HASHES = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
    "sha384": "SHA-384", "sha512": "SHA-512", "sha3-224": "SHA3-224",
    "sha3-256": "SHA3-256", "sha3-384": "SHA3-384", "sha3-512": "SHA3-512",
}


def literal(word):
    def part(value):
        if value["Type"] == "Lit":
            return value["Value"]
        if value["Type"] == "SglQuoted":
            return value.get("Value", "")
        if value["Type"] == "DblQuoted":
            parts = [part(item) for item in value.get("Parts", [])]
            return "".join(parts) if all(item is not None for item in parts) else None
        return None

    parts = [part(item) for item in word.get("Parts", [])]
    return "".join(parts) if parts and all(item is not None for item in parts) else None


def calls(node):
    if isinstance(node, dict):
        if node.get("Type") == "CallExpr":
            yield node
        for value in node.values():
            yield from calls(value)
    elif isinstance(node, list):
        for value in node:
            yield from calls(value)


def main():
    assets = {}
    unresolved = Counter()
    file_counts = {"scanned": 0, "parse-error": 0}
    for directory, _, filenames in os.walk(ROOT, followlinks=False):
        for filename in sorted(filenames):
            path = Path(directory, filename)
            if path.suffix not in (".sh", ".bash"):
                continue
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
                raise RuntimeError("shell: source file cannot be inspected")
            source = path.read_bytes()
            parsed = subprocess.run(
                ["/usr/local/bin/shfmt", "-ln", "bash", "--to-json"], input=source,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            if parsed.returncode:
                if parsed.returncode == 1 and re.match(rb"^\d+:\d+: ", parsed.stderr):
                    file_counts["parse-error"] += 1
                    continue
                raise RuntimeError("shell: parser failed")
            tree = json.loads(parsed.stdout)
            file_counts["scanned"] += 1
            for call in calls(tree):
                args = [literal(word) for word in call.get("Args", [])]
                if not args:
                    continue
                if args[0] is None:
                    unresolved["dynamic-command"] += 1
                    continue
                if args[0] in ("eval", "source", "."):
                    unresolved["eval" if args[0] == "eval" else "source"] += 1
                    continue
                command = os.path.basename(args[0])
                algorithm = None
                primitive = "hash"
                if command.endswith("sum") and command[:-3] in HASHES:
                    algorithm = HASHES[command[:-3]]
                elif command in ("gpg", "gpg2", "ssh-keygen", "age", "sops", "keytool"):
                    unresolved["other-crypto-tool"] += 1
                elif command == "openssl":
                    if len(args) < 2 or args[1] is None:
                        unresolved["openssl"] += 1
                        continue
                    subcommand = args[1].lower()
                    if subcommand in HASHES:
                        algorithm = HASHES[subcommand]
                    elif subcommand == "base64":
                        continue
                    elif subcommand in ("req", "genpkey"):
                        option = "-newkey" if subcommand == "req" else "-algorithm"
                        values = [args[i + 1] for i, value in enumerate(args[:-1])
                                  if value is not None and value.lower() == option]
                        if len(values) == 1 and values[0] is not None:
                            match = re.fullmatch(r"rsa(?::([1-9][0-9]*))?", values[0], re.IGNORECASE)
                            if match:
                                algorithm = "RSA" + ("-" + match.group(1) if match.group(1) else "")
                                primitive = "other"
                        unresolved["openssl"] += 1
                    elif subcommand in ("dgst", "enc"):
                        options = [item.lower().lstrip("-") for item in args[2:]
                                   if item is not None and item.startswith("-")]
                        if subcommand == "dgst":
                            algorithm = next((HASHES[item] for item in options if item in HASHES), None)
                        else:
                            cipher = next((item for item in options if re.fullmatch(
                                r"aes-(128|192|256)-(cbc|ctr|ecb|gcm|ccm)", item)), None)
                            if cipher:
                                algorithm = cipher.upper()
                                primitive = "block-cipher"
                        if algorithm is None:
                            unresolved["openssl"] += 1
                    else:
                        unresolved["openssl"] += 1
                if algorithm:
                    key = (algorithm, primitive)
                    location = f"{path.relative_to(ROOT)}:{call['Pos']['Line']}"
                    assets.setdefault(key, set()).add(location)
    if not file_counts["scanned"]:
        raise RuntimeError("shell: no source files could be parsed")
    components = [{
        "type": "cryptographic-asset", "bom-ref": "algorithm/" + name, "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive}},
        "evidence": {"occurrences": [{"location": location} for location in sorted(locations)]},
    } for (name, primitive), locations in sorted(assets.items())]
    document = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"properties": [
            {"name": "cncf:cbom:shellUnresolvedCommands", "value": str(sum(unresolved.values()))},
            {"name": "cncf:cbom:shellUnresolvedCategories", "value": json.dumps(unresolved, sort_keys=True)},
            {"name": "cncf:cbom:shellFileCounts", "value": json.dumps(file_counts, sort_keys=True)},
        ]},
        "components": components,
    }
    Path("/out/cbom.json").write_text(json.dumps(document), encoding="utf-8")


if __name__ == "__main__":
    main()
