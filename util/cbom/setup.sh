#!/usr/bin/env bash
# Install only the pinned scan image and validation schemas; Python deps are explicit.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCHEMA_DIR="${CBOM_SCHEMA_DIR:-$SCRIPT_DIR/../../.local/cbom/schema}"
mkdir -p "$SCHEMA_DIR"
for schema in bom-1.6.schema.json spdx.schema.json jsf-0.82.schema.json; do
  curl -fsSL --retry 3 "https://raw.githubusercontent.com/CycloneDX/specification/55343ba19dee1785acf1ce9191540d5fd7b590db/schema/$schema" \
    -o "$SCHEMA_DIR/$schema"
done
docker build --quiet -t cncf-cbom:local "$SCRIPT_DIR"
