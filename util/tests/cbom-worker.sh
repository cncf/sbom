#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
trap 'echo "FAILED line $LINENO: $BASH_COMMAND" >&2' ERR
export S3_ENDPOINT=https://example.invalid S3_REGION=test CBOM_RESULT_FILE="$TMP/result.json"
export CALLS="$TMP/calls" ROOT MODE=success
: >"$CALLS"
for repo in broken unsupported skipped good; do
  jq -nc --arg repo "$repo" '{owner:"example",repo:$repo,tag:"v1.0.0",bucket:"projects",key_prefix:("parent/"+$repo+"/"),supplier:"Parent"}'
done >"$TMP/plan.jsonl"
git() {
  echo "git $*" >>"$CALLS"
  if [[ "$MODE" == local ]]; then
    if [[ "$*" == *" fetch "* ]]; then
      command git -C "$2" -c credential.helper= fetch --quiet --depth 1 "$LOCAL_REPO" "${@: -1}"
    else
      command git "$@"
    fi
    return
  fi
  [[ "$MODE" != clone-fail ]] || return 1
  case "$*" in
    *rev-parse*) [[ "$MODE" != tag-fail ]] || return 1; printf '%040d\n' 1 ;;
    *checkout*|*fetch*) return 0 ;;
    *) mkdir -p "${@: -1}" ;;
  esac
}
python3() {
  local result="" output="" repo="" commit=""
  while [[ $# -gt 0 ]]; do
    case "$1" in --result) result="$2"; shift ;; --output) output="$2"; shift ;;
      --repo) repo="$2"; shift ;; --commit) commit="$2"; shift ;; esac
    shift
  done
  [[ "$MODE" != local || "$commit" == "$EXPECTED_COMMIT" ]] || return 1
  echo "$repo" >>"$CALLS"
  case "$repo" in
    unsupported) echo '{"status":"unsupported","uploaded":0}' >"$result" ;;
    skipped) echo '{"status":"skipped","uploaded":0,"reason":"no recognized source files"}' >"$result" ;;
    broken) echo '{"status":"failed","uploaded":0}' >"$result"; return 1 ;;
    *) echo '{"status":"partial","uploaded":0,"crypto_assets":0,"zero_findings":true}' >"$result"
       echo '{"bomFormat":"CycloneDX"}' >"$output" ;;
  esac
}
aws() {
  [[ "$MODE" != upload-fail ]] || return 1
  echo "$*" >>"$CALLS"
}
export -f git python3 aws
if bash "$ROOT/util/cbom-worker.sh" "$TMP/plan.jsonl" 0 1 >"$TMP/log" 2>&1; then
  echo "Expected failing scanner to fail worker"; exit 1
fi
jq -e '.uploaded == 1 and .failed == ["example/broken@v1.0.0"] and .unsupported == ["example/unsupported@v1.0.0"] and .skipped == ["example/skipped@v1.0.0"] and .partial == ["example/good@v1.0.0"] and (.zero_findings|length)==1' "$CBOM_RESULT_FILE"
grep -q '::notice title=cbom-unsupported::example/unsupported@v1.0.0' "$TMP/log"
grep -q '::notice title=cbom-skipped::example/skipped@v1.0.0' "$TMP/log"
grep -q 'parent/good/1.0.0/parent_good_1_0_0_cbom.json' "$CALLS"
! grep -q '_spdx.json' "$CALLS"
[[ "$(grep -c '^s3api put-object ' "$CALLS")" -eq 1 ]]
for repo in unsupported skipped; do
  jq -c --arg repo "$repo" 'select(.repo==$repo)' "$TMP/plan.jsonl" >"$TMP/no-scanner.jsonl"
  bash "$ROOT/util/cbom-worker.sh" "$TMP/no-scanner.jsonl" 0 1 >"$TMP/no-scanner.log" 2>&1
  jq -e --arg repo "$repo" '.uploaded == 0 and (.failed | length) == 0 and .items[0].status == $repo' "$CBOM_RESULT_FILE"
done
grep -q 'refs/tags/v1.0.0^{commit}' "$CALLS"
grep -q 'refs/tags/v1.0.0:refs/tags/v1.0.0' "$CALLS"
# Independent round-robin shards cover all items, including after a scanner failure.
: >"$CALLS"
for worker in 0 1; do
  CBOM_RESULT_FILE="$TMP/shard-$worker.json" bash "$ROOT/util/cbom-worker.sh" "$TMP/plan.jsonl" "$worker" 2 >"$TMP/log" 2>&1 || true
done
[[ "$(grep -cE '^(good|unsupported|skipped|broken)$' "$CALLS")" -eq 4 ]]
jq -c 'select(.repo=="good")' "$TMP/plan.jsonl" >"$TMP/good.jsonl"
MODE=upload-fail
if bash "$ROOT/util/cbom-worker.sh" "$TMP/good.jsonl" 0 1 >"$TMP/log" 2>&1; then
  echo "Expected upload failure"; exit 1
fi
jq -e '.uploaded==0 and .failed==["example/good@v1.0.0"]' "$CBOM_RESULT_FILE"
for MODE in clone-fail tag-fail; do
  : >"$CALLS"
  if bash "$ROOT/util/cbom-worker.sh" "$TMP/good.jsonl" 0 1 >"$TMP/log" 2>&1; then
    echo "Expected checkout failure: $MODE"; exit 1
  fi
  ! grep -qE '^(good|s3api )' "$CALLS"
  jq -e '.uploaded==0 and .failed==["example/good@v1.0.0"]' "$CBOM_RESULT_FILE"
done
MODE=success
for bad in '.key_prefix="../escape/"' '.tag=null' '.supplier="bad\u001fvalue"' '.owner=7'; do
  cat "$TMP/good.jsonl" >"$TMP/unsafe.jsonl"
  jq -c "$bad" "$TMP/good.jsonl" >>"$TMP/unsafe.jsonl"
  cat "$TMP/good.jsonl" >>"$TMP/unsafe.jsonl"
  : >"$CALLS"
  if bash "$ROOT/util/cbom-worker.sh" "$TMP/unsafe.jsonl" 0 1 >"$TMP/log" 2>&1; then
    echo "Unsafe plan accepted: $bad"; exit 1
  fi
  [[ ! -s "$CALLS" ]]
done
printf '{"owner":\n' >>"$TMP/unsafe.jsonl"
if bash "$ROOT/util/cbom-worker.sh" "$TMP/unsafe.jsonl" 0 1 >"$TMP/log" 2>&1; then
  echo "Malformed plan accepted"; exit 1
fi
[[ ! -s "$CALLS" ]]
jq -c '.tag="tool@v1.0.0"' "$TMP/good.jsonl" >"$TMP/at-tag.jsonl"
bash "$ROOT/util/cbom-worker.sh" "$TMP/at-tag.jsonl" 0 1 >"$TMP/log" 2>&1
grep -q 'refs/tags/tool@v1.0.0^{commit}' "$CALLS"
grep -q 'parent/good/tool@v1.0.0/parent_good_tool@v1_0_0_cbom.json' "$CALLS"
if bash "$ROOT/util/cbom-worker.sh" "$TMP/good.jsonl" 2 2 >"$TMP/log" 2>&1; then
  echo "Invalid shard accepted"; exit 1
fi
jq -c '.key_prefix="project/"' "$TMP/good.jsonl" >"$TMP/project.jsonl"
bash "$ROOT/util/cbom-worker.sh" "$TMP/project.jsonl" 0 1 >"$TMP/log" 2>&1
grep -q 'project/1.0.0/project_1_0_0_cbom.json' "$CALLS"
export LOCAL_REPO="$TMP/local-repo"
command git init --quiet "$LOCAL_REPO"
command git -C "$LOCAL_REPO" -c user.name=test -c user.email=test@example.invalid commit --quiet --allow-empty -m tag
export EXPECTED_COMMIT
EXPECTED_COMMIT="$(command git -C "$LOCAL_REPO" rev-parse HEAD)"
command git -C "$LOCAL_REPO" tag v1.0.0
command git -C "$LOCAL_REPO" -c user.name=test -c user.email=test@example.invalid commit --quiet --allow-empty -m branch
command git -C "$LOCAL_REPO" branch v1.0.0
MODE=local bash "$ROOT/util/cbom-worker.sh" "$TMP/good.jsonl" 0 1 >"$TMP/log" 2>&1
grep -q 'refs/tags/v1.0.0:refs/tags/v1.0.0' "$CALLS"
echo "CBOM worker failure, key and shard tests passed"
