#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUTPUT_DIR="${OUTPUT_DIR:-$ROOT_DIR/tooling-sbom-out}"
WAYBILL_VERSION="${WAYBILL_VERSION:-v0.10.0}"
REPO_URL="${REPO_URL:-https://github.com/cncf/sbom.git}"
ROOT_PACKAGE_NAME="${ROOT_PACKAGE_NAME:-cncf/sbom-tooling}"
SKIP_REPO_SBOM="false"
export WAYBILL_VERSION

usage() {
  cat <<'EOF'
Usage: ./util/generate-tooling-sbom.sh [--output-dir <dir>] [--skip-repo-sbom]

Generates:
  - tooling-repo.spdx.json: SBOM for this repository's tooling source
  - tooling-ci.spdx.json:   SBOM for the GitHub Actions/generation chain
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir)
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --skip-repo-sbom)
      SKIP_REPO_SBOM="true"
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

WORKFLOW_DIR="$ROOT_DIR/.github/workflows"
TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
REPO_COMMIT="${GITHUB_SHA:-$(git -C "$ROOT_DIR" rev-parse HEAD 2>/dev/null || echo unknown)}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Error: required command not found: $1" >&2
    exit 1
  fi
}

spdx_id() {
  echo "$1" | tr '[:lower:]' '[:upper:]' | sed 's/[^A-Z0-9]/-/g'
}

fix_spdx_document_name() {
  local file="$1"
  local fallback_name="${2:-}"

  if [[ ! -s "$file" ]]; then
    echo "Error: SBOM file is missing or empty: $file" >&2
    return 1
  fi

  local spdx_id_value
  spdx_id_value=$(jq -r '
    (.documentDescribes? | if type == "array" and length > 0 then .[0] else empty end),
    (.relationships? | if type == "array" then .[] | select(.relationshipType == "DESCRIBES") | .relatedSpdxElement else empty end)
  ' "$file" | head -n 1)

  local expected_name=""
  if [[ -n "$spdx_id_value" && "$spdx_id_value" != "null" ]]; then
    expected_name=$(jq -r --arg sid "$spdx_id_value" '
      .packages[]? | select(.SPDXID == $sid) |
      if (.versionInfo != null and .versionInfo != "" and .versionInfo != "NOASSERTION") then
        (.name + " " + .versionInfo)
      else
        .name
      end
    ' "$file" | head -n 1)
  fi

  if [[ -z "$expected_name" || "$expected_name" == "null" ]]; then
    if [[ -n "$fallback_name" ]]; then
      expected_name="$fallback_name"
    else
      echo "Error: Unable to derive a valid document name for $file" >&2
      return 1
    fi
  fi

  local current_name
  current_name=$(jq -r '.name // empty' "$file")

  if [[ -z "$current_name" || "$current_name" == tmp.* || "$current_name" == /tmp/* ]]; then
    jq --arg name "$expected_name" '.name = $name' "$file" > "${file}.tmp" && mv "${file}.tmp" "$file"
    echo "Updated invalid SPDX document name from '$current_name' to '$expected_name' in $file"
    return 0
  fi

  if [[ "$current_name" != "$expected_name" ]]; then
    jq --arg name "$expected_name" '.name = $name' "$file" > "${file}.tmp" && mv "${file}.tmp" "$file"
    echo "Updated SPDX document name from '$current_name' to '$expected_name' in $file"
  fi
}

package_json() {
  local spdx_id_value="$1"
  local name="$2"
  local version="$3"
  local download_location="$4"
  local supplier="$5"
  local homepage="$6"
  local purpose="$7"

  jq -n \
    --arg spdx_id "$spdx_id_value" \
    --arg name "$name" \
    --arg version "$version" \
    --arg download_location "$download_location" \
    --arg supplier "$supplier" \
    --arg homepage "$homepage" \
    --arg purpose "$purpose" \
    '{
      SPDXID: $spdx_id,
      name: $name,
      versionInfo: $version,
      downloadLocation: $download_location,
      filesAnalyzed: false,
      supplier: $supplier,
      homepage: $homepage,
      primaryPackagePurpose: $purpose,
      licenseConcluded: "NOASSERTION",
      licenseDeclared: "NOASSERTION",
      copyrightText: "NOASSERTION"
    }'
}

generate_repo_sbom() {
  local output_file="$OUTPUT_DIR/tooling-repo.spdx.json"
  local temp_dir

  if [[ "$SKIP_REPO_SBOM" == "true" ]]; then
    echo "Skipping repository tooling SBOM generation"
    return
  fi

  require_cmd waybill
  require_cmd git

  temp_dir="$(mktemp -d)"
  git -C "$ROOT_DIR" archive HEAD -- . ':(exclude)tooling-sbom' | tar -x -C "$temp_dir"

  if ! waybill sbom scan \
    --path "$temp_dir" \
    --format spdx-2.3-json \
    --clearly-defined --no-go-mod-why \
    --root-name "$ROOT_PACKAGE_NAME" \
    --root-version "$REPO_COMMIT" \
    --repo "$REPO_URL" \
    --git-ref "$REPO_COMMIT" \
    --output "$output_file"; then
    rm -rf "$temp_dir"
    return 1
  fi

  fix_spdx_document_name "$output_file" "$ROOT_PACKAGE_NAME $REPO_COMMIT"
  rm -rf "$temp_dir"
}

generate_ci_sbom() {
  local output_file="$OUTPUT_DIR/tooling-ci.spdx.json"
  local temp_dir
  temp_dir="$(mktemp -d)"

  local packages_file="$temp_dir/packages.jsonl"
  local relationships_file="$temp_dir/relationships.jsonl"

  local root_spdx="SPDXRef-Package-Tooling-CI"
  package_json \
    "$root_spdx" \
    "cncf/sbom-ci-generation-chain" \
    "$REPO_COMMIT" \
    "$REPO_URL" \
    "Organization: CNCF" \
    "${REPO_URL%.git}" \
    "APPLICATION" >> "$packages_file"

  jq -n --arg source "SPDXRef-DOCUMENT" --arg target "$root_spdx" \
    '{spdxElementId:$source, relationshipType:"DESCRIBES", relatedSpdxElement:$target}' >> "$relationships_file"

  while IFS= read -r ref; do
    [[ -z "$ref" ]] && continue

    local spdx_ref
    local name
    local version
    local download_location
    local homepage
    local supplier
    local purpose="FRAMEWORK"

    if [[ "$ref" == ./* ]]; then
      spdx_ref="SPDXRef-$(spdx_id "$ref")"
      name="Local workflow ${ref}"
      version="$REPO_COMMIT"
      download_location="$REPO_URL"
      homepage="${REPO_URL%.git}/blob/${REPO_COMMIT}/${ref#./}"
      supplier="Organization: CNCF"
      purpose="SOURCE"
    else
      local action_name="${ref%@*}"
      local action_version="${ref##*@}"
      spdx_ref="SPDXRef-$(spdx_id "$action_name-$action_version")"
      name="GitHub Action ${action_name}"
      version="$action_version"
      download_location="https://github.com/${action_name}"
      homepage="https://github.com/${action_name}"
      supplier="Organization: GitHub"
    fi

    package_json \
      "$spdx_ref" \
      "$name" \
      "$version" \
      "$download_location" \
      "$supplier" \
      "$homepage" \
      "$purpose" >> "$packages_file"

    jq -n --arg source "$root_spdx" --arg target "$spdx_ref" \
      '{spdxElementId:$source, relationshipType:"DEPENDS_ON", relatedSpdxElement:$target}' >> "$relationships_file"
  done < <(sed -nE 's/^[[:space:]]*uses:[[:space:]]*([^[:space:]]+).*$/\1/p' "$WORKFLOW_DIR"/*.yml | sort -u)

  package_json \
    "SPDXRef-Package-ToolingWorkflow" \
    "Local workflow .github/workflows/generate-tooling-sbom.yml" \
    "$REPO_COMMIT" \
    "$REPO_URL" \
    "Organization: CNCF" \
    "${REPO_URL%.git}/blob/${REPO_COMMIT}/.github/workflows/generate-tooling-sbom.yml" \
    "SOURCE" >> "$packages_file"
  jq -n --arg source "$root_spdx" --arg target "SPDXRef-Package-ToolingWorkflow" \
    '{spdxElementId:$source, relationshipType:"DEPENDS_ON", relatedSpdxElement:$target}' >> "$relationships_file"

  package_json \
    "SPDXRef-Package-ToolingScript" \
    "Local script util/generate-tooling-sbom.sh" \
    "$REPO_COMMIT" \
    "$REPO_URL" \
    "Organization: CNCF" \
    "${REPO_URL%.git}/blob/${REPO_COMMIT}/util/generate-tooling-sbom.sh" \
    "SOURCE" >> "$packages_file"
  jq -n --arg source "$root_spdx" --arg target "SPDXRef-Package-ToolingScript" \
    '{spdxElementId:$source, relationshipType:"DEPENDS_ON", relatedSpdxElement:$target}' >> "$relationships_file"

  package_json \
    "SPDXRef-Package-Waybill" \
    "Waybill" \
    "$WAYBILL_VERSION" \
    "https://github.com/kusari-oss/waybill/releases/download/${WAYBILL_VERSION}/waybill-${WAYBILL_VERSION}-x86_64-unknown-linux-gnu.tar.gz" \
    "Organization: Kusari" \
    "https://github.com/kusari-oss/waybill" \
    "APPLICATION" >> "$packages_file"
  jq -n --arg source "$root_spdx" --arg target "SPDXRef-Package-Waybill" \
    '{spdxElementId:$source, relationshipType:"DEPENDS_ON", relatedSpdxElement:$target}' >> "$relationships_file"

  local cbomkit_image cdxgen_url zagware_url go_url shfmt_url powershell_url bulwark_url node_url luaparse_url tree_sitter_url tree_sitter_perl_url
  cbomkit_image="$(sed -n 's/^FROM \(ghcr.io\/cbomkit\/cbomkit-action@[^ ]*\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  cdxgen_url="$(sed -n 's/.*\(https:\/\/github.com\/cdxgen\/cdxgen\/releases\/download\/[^ ]*\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  zagware_url="$(sed -n 's/.*\(https:\/\/codeload.github.com\/zagware\/zagware-scanner\/tar.gz\/[^ ]*\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  go_url="$(sed -n 's/.*\(https:\/\/go.dev\/dl\/[^ ]*\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  shfmt_url="$(sed -n 's/.*\(https:\/\/github.com\/mvdan\/sh\/releases\/download\/[^ ]*\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  powershell_url="$(sed -n 's/.*\(https:\/\/github.com\/PowerShell\/PowerShell\/releases\/download\/[^ ]*\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  bulwark_url="$(sed -n 's/.*\(https:\/\/codeload.github.com\/Cloud-Strategy-Inc\/pqc-scanner\/tar.gz\/[^ ]*\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  node_url="$(sed -n 's/.*\(https:\/\/nodejs.org\/dist\/[^ ]*\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  luaparse_url="$(sed -n 's/.*\(https:\/\/codeload.github.com\/fstirlitz\/luaparse\/tar.gz\/[^ ]*\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  tree_sitter_url="$(sed -n 's/.*\(https:\/\/files.pythonhosted.org\/[^ ]*\/tree_sitter-0[^ ]*\.whl\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  tree_sitter_perl_url="$(sed -n 's/.*\(https:\/\/files.pythonhosted.org\/[^ ]*\/tree_sitter_perl-[^ ]*\.whl\).*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile")"
  package_json "SPDXRef-Package-CBOMkit" "CBOMkit-action" "${cbomkit_image##*@}" \
    "https://${cbomkit_image}" "Organization: PQCA" "https://github.com/cbomkit/cbomkit-action" \
    "APPLICATION" >> "$packages_file"
  package_json "SPDXRef-Package-cdxgen" "cdxgen" "$(cut -d/ -f8 <<<"$cdxgen_url")" \
    "$cdxgen_url" "Organization: cdxgen" "https://github.com/cdxgen/cdxgen" \
    "APPLICATION" >> "$packages_file"
  package_json "SPDXRef-Package-Zagware" "zagware-scanner" "${zagware_url##*/}" \
    "$zagware_url" "Organization: Zagware" "https://github.com/zagware/zagware-scanner" \
    "APPLICATION" >> "$packages_file"
  package_json "SPDXRef-Package-Go" "Go toolchain" "$(basename "$go_url" | cut -d. -f1-3)" \
    "$go_url" "Organization: The Go Authors" "https://go.dev/" \
    "APPLICATION" >> "$packages_file"
  package_json "SPDXRef-Package-shfmt" "shfmt" "$(cut -d/ -f8 <<<"$shfmt_url")" \
    "$shfmt_url" "NOASSERTION" "https://github.com/mvdan/sh" \
    "APPLICATION" >> "$packages_file"
  package_json "SPDXRef-Package-PowerShell" "PowerShell" "$(cut -d/ -f8 <<<"$powershell_url")" \
    "$powershell_url" "Organization: Microsoft" "https://github.com/PowerShell/PowerShell" \
    "APPLICATION" >> "$packages_file"
  package_json "SPDXRef-Package-bulwark-scan" "bulwark-scan" "${bulwark_url##*/}" \
    "$bulwark_url" "Organization: Cloud Strategy Inc." "https://github.com/Cloud-Strategy-Inc/pqc-scanner" \
    "APPLICATION" >> "$packages_file"
  package_json "SPDXRef-Package-Node" "Node.js" "$(cut -d/ -f5 <<<"$node_url")" \
    "$node_url" "NOASSERTION" "https://nodejs.org/" "APPLICATION" >> "$packages_file"
  package_json "SPDXRef-Package-luaparse" "luaparse" "${luaparse_url##*/}" \
    "$luaparse_url" "NOASSERTION" "https://github.com/fstirlitz/luaparse" "APPLICATION" >> "$packages_file"
  package_json "SPDXRef-Package-tree-sitter" "tree-sitter" "0.27.0" \
    "$tree_sitter_url" "NOASSERTION" "https://github.com/tree-sitter/py-tree-sitter" "LIBRARY" >> "$packages_file"
  package_json "SPDXRef-Package-tree-sitter-perl" "tree-sitter-perl" "2.1.2" \
    "$tree_sitter_perl_url" "NOASSERTION" "https://github.com/tree-sitter-perl/tree-sitter-perl" "LIBRARY" >> "$packages_file"
  for spdx_ref in SPDXRef-Package-CBOMkit SPDXRef-Package-cdxgen SPDXRef-Package-Zagware SPDXRef-Package-Go SPDXRef-Package-shfmt SPDXRef-Package-PowerShell SPDXRef-Package-bulwark-scan SPDXRef-Package-Node SPDXRef-Package-luaparse SPDXRef-Package-tree-sitter SPDXRef-Package-tree-sitter-perl; do
    jq -n --arg source "$root_spdx" --arg target "$spdx_ref" \
      '{spdxElementId:$source, relationshipType:"DEPENDS_ON", relatedSpdxElement:$target}' >> "$relationships_file"
  done
  while IFS= read -r url; do
    local tool version homepage
    if [[ "$url" == https://static.rust-lang.org/* ]]; then
      tool="$(basename "$url" | cut -d- -f1)"
      version="$(basename "$url" | cut -d- -f2)"
      homepage="https://www.rust-lang.org"
    elif [[ "$url" == *rusi-linux-amd64 ]]; then
      tool="rusi"
      version="$(cut -d/ -f8 <<<"$url")"
      homepage="https://github.com/cdxgen/cdxgen-plugins-bin/tree/${version}/thirdparty/rusi"
    else
      tool="dosai"
      version="$(cut -d/ -f8 <<<"$url")"
      homepage="https://github.com/owasp-dep-scan/dosai"
    fi
    spdx_ref="SPDXRef-Package-$(spdx_id "$tool")"
    package_json "$spdx_ref" "$tool" "$version" "$url" "NOASSERTION" "$homepage" \
      "APPLICATION" >> "$packages_file"
    jq -n --arg source "$root_spdx" --arg target "$spdx_ref" \
      '{spdxElementId:$source, relationshipType:"DEPENDS_ON", relatedSpdxElement:$target}' >> "$relationships_file"
  done < <(sed -n '/^ADD /s/.*\(https:\/\/[^ ]*\) .*/\1/p' "$ROOT_DIR/util/cbom/Dockerfile" |
    grep -E 'static\.rust-lang\.org|rusi-linux-amd64|Dosai-linux-amd64-full')

  package_json \
    "SPDXRef-Package-AWSCLI" \
    "AWS CLI" \
    "latest" \
    "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" \
    "Organization: Amazon Web Services" \
    "https://aws.amazon.com/cli/" \
    "APPLICATION" >> "$packages_file"
  jq -n --arg source "$root_spdx" --arg target "SPDXRef-Package-AWSCLI" \
    '{spdxElementId:$source, relationshipType:"DEPENDS_ON", relatedSpdxElement:$target}' >> "$relationships_file"

  package_json \
    "SPDXRef-Package-GitHubCLI" \
    "GitHub CLI" \
    "latest" \
    "https://cli.github.com/packages" \
    "Organization: GitHub" \
    "https://cli.github.com/" \
    "APPLICATION" >> "$packages_file"
  jq -n --arg source "$root_spdx" --arg target "SPDXRef-Package-GitHubCLI" \
    '{spdxElementId:$source, relationshipType:"DEPENDS_ON", relatedSpdxElement:$target}' >> "$relationships_file"

  package_json \
    "SPDXRef-Package-YQ" \
    "yq" \
    "latest" \
    "https://github.com/mikefarah/yq/releases/latest/download/yq_linux_amd64" \
    "Person: Mike Farah" \
    "https://github.com/mikefarah/yq" \
    "APPLICATION" >> "$packages_file"
  jq -n --arg source "$root_spdx" --arg target "SPDXRef-Package-YQ" \
    '{spdxElementId:$source, relationshipType:"DEPENDS_ON", relatedSpdxElement:$target}' >> "$relationships_file"

  package_json \
    "SPDXRef-Package-GoToolchain" \
    "Go toolchain" \
    "1.24" \
    "https://go.dev/dl/" \
    "Organization: Go team" \
    "https://go.dev/" \
    "APPLICATION" >> "$packages_file"
  jq -n --arg source "$root_spdx" --arg target "SPDXRef-Package-GoToolchain" \
    '{spdxElementId:$source, relationshipType:"DEPENDS_ON", relatedSpdxElement:$target}' >> "$relationships_file"

  jq -s \
    --arg timestamp "$TIMESTAMP" \
    --arg namespace "https://github.com/cncf/sbom/tooling-ci/${REPO_COMMIT}" \
    --slurpfile packages "$packages_file" \
    --slurpfile relationships "$relationships_file" \
    '{
      spdxVersion: "SPDX-2.3",
      dataLicense: "CC0-1.0",
      SPDXID: "SPDXRef-DOCUMENT",
      name: "cncf/sbom CI generation chain",
      documentNamespace: $namespace,
      creationInfo: {
        created: $timestamp,
        creators: [
          "Tool: util/generate-tooling-sbom.sh",
          ("Tool: Waybill " + env.WAYBILL_VERSION)
        ]
      },
      packages: $packages,
      relationships: $relationships
    }' > "$output_file"

  rm -rf "$temp_dir"
}

main() {
  require_cmd jq
  mkdir -p "$OUTPUT_DIR"

  generate_repo_sbom
  generate_ci_sbom

  echo "Generated tooling SBOM artifacts in: $OUTPUT_DIR"
  ls -1 "$OUTPUT_DIR"
}

main "$@"
