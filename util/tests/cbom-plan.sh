#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
trap 'echo "FAILED line $LINENO: $BASH_COMMAND" >&2' ERR
mkdir -p "$TMP/data"
printf 'repositories:\n  - {owner: example, repo: tool, name: Example}\n' >"$TMP/data/repositories.yaml"
export SBOM_DATA_DIR="$TMP/data" PROJECT_SOURCE=manual PROJECT_BUCKET=projects SUBPROJECT_BUCKET=subprojects
export S3_ENDPOINT=https://example.invalid S3_REGION=test BOM_KINDS=both EXISTING=spdx LIST_FAIL=false

gh() {
  if [[ "$2" == graphql ]]; then
    echo '{"data":{"r0":{"releases":{"nodes":[{"tagName":"v2.0.0","isDraft":false,"isPrerelease":false,"publishedAt":"2099-01-01T00:00:00Z"},{"tagName":"v1.0.0","isDraft":false,"isPrerelease":false,"publishedAt":"2000-01-01T00:00:00Z"}]},"refs":{"nodes":[]}}}}'
  elif [[ "$2" == *missing* ]]; then
    return 1
  else
    echo "refs/tags/${2##*/}"
  fi
}
aws() {
  [[ "$LIST_FAIL" == false ]] || return 1
  if [[ "$EXISTING" != none ]]; then
    if [[ "$EXISTING" == wrong-bucket && "$*" == *"--bucket projects "* ]]; then
      echo None
    elif [[ "$EXISTING" == both ]]; then
      printf 'example/2.0.0/example_2_0_0_spdx.json\texample/2.0.0/example_2_0_0_cbom.json\n'
    else
      local suffix="$EXISTING"
      [[ "$suffix" == wrong-bucket ]] && suffix=cbom
      echo "example/2.0.0/example_2_0_0_${suffix}.json"
    fi
  fi
}
export -f gh aws
plan() { bash "$ROOT/util/sbom-plan.sh" "$TMP/sbom.jsonl" "$TMP/cbom.jsonl" >"$TMP/output"; }
count() { [[ "$(wc -l <"$TMP/$1.jsonl")" -eq "$2" ]]; }
plan
count sbom 0; count cbom 1
EXISTING=cbom plan
count sbom 1; count cbom 0
EXISTING=both plan
count sbom 0; count cbom 0
EXISTING=none plan
count sbom 1; count cbom 1
(unset BOM_KINDS; EXISTING=none plan)
count sbom 1; count cbom 0
EXISTING=wrong-bucket plan
count cbom 1
BOM_KINDS=cbom FORCE_REGENERATE=true plan
count sbom 0; count cbom 1
PROJECT_FILTER=example/tool EXACT_TAGS='v1.0.0, v2.0.0,v1.0.0' BOM_KINDS=cbom plan
count sbom 0; count cbom 2
grep -q '"tag":"v1.0.0"' "$TMP/cbom.jsonl"
BOM_KINDS=cbom RELEASES_MODE=latest MAX_RELEASES=2 plan
count cbom 2
for bad in v1.0.0-rc1 v1.0.0-RC1 'api/v1.0.0' 'v1.0.0,,v2.0.0' 'v1.0.0../x' ''; do
  [[ -n "$bad" ]] || continue
  if PROJECT_FILTER=example/tool EXACT_TAGS="$bad" plan 2>"$TMP/err"; then
    echo "Expected invalid tag failure: $bad" >&2; exit 1
  fi
done
if EXACT_TAGS=v1.0.0 plan 2>"$TMP/err"; then echo "Missing project filter accepted"; exit 1; fi
if PROJECT_FILTER=example/tool EXACT_TAGS=v999.0.0-missing plan 2>"$TMP/err"; then
  echo "Missing tag accepted"; exit 1
fi
if PROJECT_FILTER=example/tool EXACT_TAGS="$(printf 'v1.0.%s,' {0..10})" plan 2>"$TMP/err"; then
  echo "Too many tags accepted"; exit 1
fi
if LIST_FAIL=true plan 2>"$TMP/err"; then echo "Failed listing accepted"; exit 1; fi
for bad in 0 11 invalid; do
  if MAX_RELEASES="$bad" plan 2>"$TMP/err"; then echo "Invalid limit accepted: $bad"; exit 1; fi
done
printf 'repositories: []\n' >"$TMP/data/cncf-projects.yaml"
printf 'repositories:\n  - {owner: EXAMPLE, repo: TOOL, name: Duplicate, parent_project: Parent}\n' >"$TMP/data/discovered-repos.yaml"
PROJECT_SOURCE=all EXISTING=none plan
count sbom 1; count cbom 1
jq -e '.bucket=="projects" and .key_prefix=="example/"' "$TMP/cbom.jsonl"
echo "CBOM independent planning and backfill tests passed"
