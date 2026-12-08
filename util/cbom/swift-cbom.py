#!/usr/bin/env python3
"""Convert Bulwark's Swift findings without publishing source snippets."""

import json
from pathlib import Path
import re
import subprocess


result = subprocess.run(
    ["/opt/node/bin/node", "/opt/bulwark/cli.cjs", "/src", "--format", "json"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=540)
report = json.loads(result.stdout)
files = {file.name for file in Path("/src").glob("*.swift")}
scanned, skipped = report["filesScanned"], report["filesSkipped"]
if (type(scanned) is not int or type(skipped) is not int or
        scanned < 0 or skipped < 0 or scanned + skipped != len(files)):
    raise ValueError("swift: scanner file counts do not match staged input")
assets = {}
primitives = {"drbg", "mac", "block-cipher", "stream-cipher", "signature",
              "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae",
              "combiner", "other", "unknown"}
for finding in report["findings"]:
    name, primitive = finding["algorithm"], finding["primitive"]
    path, line = finding["file"], finding["line"]
    if (finding["language"] != "swift" or not isinstance(name, str) or
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9./+_-]{0,79}", name) or
            not isinstance(path, str) or Path(path).name != path or
            path not in files or type(line) is not int or line < 1):
        raise ValueError("swift: invalid scanner finding")
    if primitive == "key-wrap":
        primitive = "other"
    if primitive not in primitives:
        raise ValueError("swift: unknown scanner primitive")
    key = (name, primitive)
    if key not in assets:
        assets[key] = {
            "type": "cryptographic-asset", "bom-ref": f"algorithm/{len(assets)}",
            "name": name, "cryptoProperties": {"assetType": "algorithm",
                                                  "algorithmProperties": {"primitive": primitive}},
            "evidence": {"occurrences": []},
        }
    assets[key]["evidence"]["occurrences"].append({"location": path, "line": line})
document = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "metadata": {"properties": [{"name": "cncf:cbom:swiftFileCounts",
                                 "value": json.dumps({"scanned": scanned, "unscanned": skipped})}]},
    "components": list(assets.values()),
}
Path("/out/cbom.json").write_text(json.dumps(document), encoding="utf-8")
