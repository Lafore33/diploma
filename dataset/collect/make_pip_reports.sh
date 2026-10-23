#!/usr/bin/env bash
# Builds dataset/data/pip_reports/<name>@<version>.json for every package listed in
# dataset/data/missing_requirements.txt: package versions deps.dev has no requirement data for.
# Each report contains pip's metadata for that package, including requires_dist, which
# extract_dependencies.py reads as a fallback. Nothing is installed.
# The Python version should match python_version in dataset/dataset.toml
# Can be run from any directory: paths are resolved relative to this script.

DATA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../data" && pwd)"
REPORTS_DIR="$DATA_DIR/pip_reports"

mkdir -p "$REPORTS_DIR"
while read -r spec || [ -n "$spec" ]; do
  [ -z "$spec" ] && continue
  uvx --python 3.10 pip install --dry-run --no-deps --ignore-installed --quiet \
    --report "$REPORTS_DIR/${spec%%==*}@${spec##*==}.json" "$spec"
done < "$DATA_DIR/missing_requirements.txt"

ls "$REPORTS_DIR" | wc -l
