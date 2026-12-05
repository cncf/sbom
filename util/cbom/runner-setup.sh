#!/usr/bin/env bash
# Provision the same dependencies for the preflight and every CBOM worker.
set -euo pipefail

if ! python3 -c 'import ensurepip' >/dev/null 2>&1; then
  echo "Installing python3-venv for the runner's default Python"
  sudo apt-get update -q
  sudo apt-get install -y -q python3-venv
fi
python3 -m venv .local/cbom/venv
.local/cbom/venv/bin/python -m pip install --quiet -r util/cbom/requirements.txt
echo "$PWD/.local/cbom/venv/bin" >> "${GITHUB_PATH:?}"
docker info >/dev/null
bash util/cbom/setup.sh
if ! command -v aws >/dev/null; then
  curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o /tmp/cbom-aws.zip
  unzip -q /tmp/cbom-aws.zip -d /tmp/cbom-aws
  sudo /tmp/cbom-aws/aws/install
fi
aws --version
