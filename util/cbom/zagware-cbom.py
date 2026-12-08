#!/usr/bin/env python3
"""Run Zagware's source detector and CycloneDX exporter without executing source."""

import importlib
import json
import subprocess
import sys

sys.path.insert(0, "/opt/zagware")
import scanner
from zagware_cbom import common

name = sys.argv[1]
if name == "go":
    result = subprocess.run(
        ["/usr/local/bin/zagware-cryptoscan-go", "-root", "/src", "-stats", "/out/stats.json"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    detections = json.loads(result.stdout)
    with open("/out/stats.json", encoding="utf-8") as source:
        stats = json.load(source)
else:
    detector = importlib.import_module("zagware_cbom." + ("c" if name == "cuda" else name) + "_detector")
    if name == "cuda":
        detector._EXTENSIONS += (".cu", ".cuh")
    stats = {}
    with common.budget(30, 0):
        detections = detector.scan("/src", lambda _: False, stats)
with open("/out/zagware-stats.json", "w", encoding="utf-8") as output:
    json.dump(stats, output)
missing = stats.get("not_inspected", [])
if missing and not (name == "c" and all(item[1] == "too-large" for item in missing)
                    and stats["files_seen"] > len(missing)):
    raise RuntimeError(f"{name}: {len(stats['not_inspected'])} source files not inspected")
findings = [scanner._cbom_from_detection(item) for item in detections]
if any(item is None for item in findings):
    raise RuntimeError(f"{name}: invalid detector output")
with open("/out/cbom.json", "w", encoding="utf-8") as output:
    json.dump(scanner.build_cbom_document(findings, {}), output)
