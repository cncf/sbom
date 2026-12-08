#!/usr/bin/env python3
"""Summarize CBOM results; missing workers must not look successful."""

import json
import os
from collections import Counter
from pathlib import Path
import sys


def summarize(directory, workers, planned, job_result):
    results = [json.loads(path.read_text()) for path in sorted(directory.glob("worker-*.json"))]
    missing = max(0, workers - len(results))
    print("### CBOM generation report\n")
    print("| Metric | Value |\n|--------|-------|")
    print(f"| Planned releases | {planned} |")
    print(f"| Workers | {workers} ({job_result}) |")
    print(f"| Workers without results | {missing} |")
    uploaded = sum(result["uploaded"] for result in results)
    print(f"| Uploaded CBOMs | {uploaded} |")
    outcomes = {}
    for key in ("failed", "unsupported", "skipped", "partial", "zero_findings"):
        outcomes[key] = sorted({item for result in results
                                for item in (result.get(key, []) if key == "skipped" else result[key])})
        print(f"| {key.replace('_', ' ').title()} | {len(outcomes[key])} |")
    for key in ("failed", "unsupported", "skipped", "partial"):
        if outcomes[key]:
            print(f"\n#### {key.title()}\n")
            for item in outcomes[key]:
                print(f"- `{item}`")
    missing_languages = Counter(
        language for result in results for item in result["items"]
        for language in set(item.get("unsupported_languages", [])))
    if missing_languages:
        print("\n#### Unsupported languages\n")
        print("These counts overlap; unsupported languages do not fail a job.")
        print("\n| Language | Releases |\n|----------|----------|")
        for language, count in sorted(missing_languages.items(), key=lambda entry: (-entry[1], entry[0])):
            print(f"| {language} | {count} |")
    processed = sum(len(result["items"]) for result in results)
    if processed != planned:
        print(f"\n::error::Expected {planned} results, received {processed}", file=sys.stderr)
    return int(bool(missing or outcomes["failed"] or job_result != "success" or processed != planned))


if __name__ == "__main__":
    sys.exit(summarize(Path(sys.argv[1]), int(os.environ["CBOM_WORKERS"]),
                       int(os.environ["CBOM_ITEMS"]), os.environ["CBOM_JOB_RESULT"]))
