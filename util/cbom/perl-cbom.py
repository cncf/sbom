#!/usr/bin/env python3
"""Detect selected Perl crypto constructors without executing source."""

import json
import os
from pathlib import Path
import sys

sys.path.insert(0, "/opt/tree-sitter")
from tree_sitter import Language, Parser
import tree_sitter_perl


# shortcut: only selected fully qualified calls are detected; add verified Perl API rules when available.
parser = Parser(Language(tree_sitter_perl.language()))
counts = {"scanned": 0, "parse-error": 0, "too-large": 0}
assets = {}
hashes = {
    b"Digest::SHA::sha1": "SHA-1", b"Digest::SHA::sha1_hex": "SHA-1",
    b"Digest::SHA::sha224": "SHA-224", b"Digest::SHA::sha224_hex": "SHA-224",
    b"Digest::SHA::sha256": "SHA-256", b"Digest::SHA::sha256_hex": "SHA-256",
    b"Digest::SHA::sha384": "SHA-384", b"Digest::SHA::sha384_hex": "SHA-384",
    b"Digest::SHA::sha512": "SHA-512", b"Digest::SHA::sha512_hex": "SHA-512",
    b"Digest::MD5::md5": "MD5", b"Digest::MD5::md5_hex": "MD5",
}
root = Path("/src")
for directory, dirs, names in os.walk(root, followlinks=False):
    dirs.sort()
    for filename in sorted(names):
        path = Path(directory, filename)
        if path.suffix not in (".pl", ".pm"):
            continue
        if path.is_symlink() or not path.is_file():
            raise ValueError("perl: invalid staged source")
        if path.stat().st_size > 1024 * 1024:
            counts["too-large"] += 1
            continue
        source = path.read_bytes()
        tree = parser.parse(source)
        if tree.root_node.has_error:
            counts["parse-error"] += 1
            continue
        counts["scanned"] += 1
        pending = [tree.root_node]
        while pending:
            node = pending.pop()
            pending.extend(reversed(node.named_children))
            name, primitive = None, "hash"
            if node.type == "function_call_expression":
                function = node.child_by_field_name("function")
                if function is not None:
                    name = hashes.get(source[function.start_byte:function.end_byte])
            elif node.type == "method_call_expression":
                invocant = node.child_by_field_name("invocant")
                method = node.child_by_field_name("method")
                argument = node.child_by_field_name("arguments")
                if invocant is None or method is None or argument is None:
                    continue
                owner = source[invocant.start_byte:invocant.end_byte]
                method_name = source[method.start_byte:method.end_byte]
                if invocant.type != "bareword" or method_name != b"new":
                    continue
                if owner == b"Digest::SHA" and argument.type == "number":
                    name = {b"1": "SHA-1", b"224": "SHA-224", b"256": "SHA-256",
                            b"384": "SHA-384", b"512": "SHA-512"}.get(
                                source[argument.start_byte:argument.end_byte])
                elif owner == b"Crypt::CBC" and argument.type == "list_expression":
                    children = argument.named_children
                    for key, value in zip(children[::2], children[1::2]):
                        if (source[key.start_byte:key.end_byte] == b"-cipher" and
                                value.type in ("string_literal", "interpolated_string_literal") and
                                source[value.start_byte:value.end_byte] in
                                (b"'Crypt::Cipher::AES'", b'"Crypt::Cipher::AES"')):
                            name, primitive = "AES", "block-cipher"
            if name is None:
                continue
            key = (name, primitive)
            if key not in assets:
                assets[key] = {"type": "cryptographic-asset", "bom-ref": f"algorithm/{len(assets)}",
                               "name": name, "cryptoProperties": {"assetType": "algorithm",
                               "algorithmProperties": {"primitive": primitive}},
                               "evidence": {"occurrences": []}}
            assets[key]["evidence"]["occurrences"].append({
                "location": path.relative_to(root).as_posix(), "line": node.start_point.row + 1})
document = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "metadata": {"properties": [{"name": "cncf:cbom:perlFileCounts",
                                 "value": json.dumps(counts, sort_keys=True)}]},
    "components": list(assets.values()),
}
Path("/out/cbom.json").write_text(json.dumps(document), encoding="utf-8")
