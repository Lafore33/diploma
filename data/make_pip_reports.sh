#!/usr/bin/env bash
# Builds data/pip_reports/<name>@<version>.json for every package listed in
# data/missing_requirements.txt: package versions deps.dev has no requirement data for.
# Each report contains pip's metadata for that package, including requires_dist, which
# extract_dependencies.py reads as a fallback. Nothing is installed.
# The Python version should match the PYTHON_VERSION in config.py

mkdir -p pip_reports
while read -r spec || [ -n "$spec" ]; do
  [ -z "$spec" ] && continue
  uvx --python 3.10 pip install --dry-run --no-deps --ignore-installed --quiet \
    --report "pip_reports/${spec%%==*}@${spec##*==}.json" "$spec"
done < missing_requirements.txt

ls pip_reports | wc -l

