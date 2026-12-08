#!/usr/bin/env bash
# Independent CBOM workers consume the same repository/tag shape as SBOM workers.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/sbom-lib.sh"
source "$SCRIPT_DIR/s3-upload.sh"
PLAN="${1:?usage: cbom-worker.sh PLAN WORKER WORKERS}"
WORKER="${2:?}" WORKERS="${3:?}"
: "${S3_ENDPOINT:?}" "${S3_REGION:?}" "${CBOM_RESULT_FILE:?}"
[[ "$WORKER" =~ ^[0-9]+$ && "$WORKERS" =~ ^[1-9][0-9]*$ && "$WORKER" -lt "$WORKERS" ]] ||
  { echo "::error::Invalid worker shard" >&2; exit 1; }
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
: >"$TMP/results.jsonl"
[[ "$S3_ENDPOINT" == https://* || "$S3_ENDPOINT" == http://* ]] || S3_ENDPOINT="https://$S3_ENDPOINT"

# Validate before invoking git or deriving paths from the plan.
jq -sce '
  def valid:
     type == "object" and
     ([.owner, .repo, .tag, .key_prefix, .bucket, .supplier] | all(.[]; type == "string")) and
     (.supplier | test("[\u0000-\u001f\u007f]") | not) and
     (.owner | test("^[A-Za-z0-9-]+$")) and
     (.repo | test("^[A-Za-z0-9_.-]+$")) and .repo != "." and .repo != ".." and
     (.tag | test("^[A-Za-z0-9][A-Za-z0-9.+_@-]*$")) and
     (.key_prefix | test("^[a-z0-9-]+/([a-z0-9-]+/)?$")) and
     (.bucket | test("^[A-Za-z0-9._-]+$"));
  if all(.[]; valid) then .[] else error("invalid CBOM plan item") end
' "$PLAN" >"$TMP/validated.jsonl"
awk -v w="$WORKER" -v n="$WORKERS" 'NR % n == w' "$TMP/validated.jsonl" >"$TMP/shard.jsonl"

build_item() {
  local owner="$1" repo="$2" tag="$3" bucket="$4" prefix="$5" supplier="$6" commit version flat status
  git init --quiet "$TMP/source" || return 1
  git -C "$TMP/source" -c credential.helper= fetch --quiet --depth 1 \
    "https://github.com/$owner/$repo.git" "refs/tags/$tag:refs/tags/$tag" || return 1
  commit="$(git -C "$TMP/source" rev-parse --verify "refs/tags/${tag}^{commit}")" || return 1
  git -C "$TMP/source" checkout --quiet --detach "$commit" || return 1
  python3 "$SCRIPT_DIR/generate-cbom.py" --source "$TMP/source" --owner "$owner" --repo "$repo" \
    --tag "$tag" --commit "$commit" --project "$supplier" --output "$TMP/cbom.json" \
    --result "$TMP/item.json" || return 1
  status="$(jq -r .status "$TMP/item.json")"
  if [[ "$status" == unsupported || "$status" == skipped ]]; then
    echo "::notice title=cbom-${status}::$owner/$repo@$tag: no CBOM uploaded; see the worker result for details"
    return 0
  fi
  version="$(sbom_version_of_tag "$tag")"
  flat="${prefix%/}"; flat="${flat//\//_}"
  upload_sbom "$TMP/cbom.json" "$bucket" "${prefix}${version}/${flat}_${version//./_}_cbom.json" || return 1
  jq '.uploaded = 1' "$TMP/item.json" >"$TMP/uploaded.json" || return 1
  mv "$TMP/uploaded.json" "$TMP/item.json"
}

FAILED=0
while IFS=$'\x1f' read -r OWNER REPO TAG BUCKET PREFIX SUPPLIER; do
  echo "::group::CBOM $OWNER/$REPO@$TAG"
  printf '{"status":"failed","uploaded":0}\n' >"$TMP/item.json"
  if ! build_item "$OWNER" "$REPO" "$TAG" "$BUCKET" "$PREFIX" "$SUPPLIER"; then
    FAILED=$((FAILED + 1))
    jq '.status = "failed"' "$TMP/item.json" >"$TMP/failed.json"
    mv "$TMP/failed.json" "$TMP/item.json"
    echo "::error title=cbom-failed::$OWNER/$REPO@$TAG"
  fi
  jq -c --arg item "$OWNER/$REPO@$TAG" '. + {item: $item}' "$TMP/item.json" >>"$TMP/results.jsonl"
  rm -rf "$TMP/source"
  rm -f "$TMP/cbom.json"
  echo "::endgroup::"
done < <(jq -r '[.owner,.repo,.tag,.bucket,.key_prefix,.supplier] | join("\u001f")' "$TMP/shard.jsonl")

RESULT="${CBOM_RESULT_FILE:?Set CBOM_RESULT_FILE}"
mkdir -p "$(dirname "$RESULT")"
jq -s '{
  uploaded: (map(.uploaded) | add // 0),
  failed: [.[] | select(.status == "failed") | .item],
  unsupported: [.[] | select(.status == "unsupported") | .item],
  skipped: [.[] | select(.status == "skipped") | .item],
  partial: [.[] | select(.status == "partial") | .item],
  zero_findings: [.[] | select(.zero_findings == true) | .item],
  items: .
}' "$TMP/results.jsonl" >"$RESULT"
[[ "$FAILED" -eq 0 ]]
