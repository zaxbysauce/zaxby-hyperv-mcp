#!/usr/bin/env bash
# GENERATED from checkpoint.manifest. Run from the repository root.
# checkpoint-artifacts-format: 2
set -eu
trace_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && git rev-parse --show-toplevel)"
trace_prefix="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && git rev-parse --show-prefix)"
trace_dir="${trace_dir}/${trace_prefix%/}"
script=.opencode/skills/issue-tracer/scripts/repro-check.sh
bash "$script" verify-generated --slug '173-176-host-proof-lab-evidence' --trace-dir "$trace_dir"
bash "$script" run --trace-dir "$trace_dir" '--base-only' '--slug' '173-176-host-proof-lab-evidence' '--base' 'e037767b70f909fb182b9a68c1d64f8e9ab18c09' '--id' 'C1' '--class' 'DISCRIMINATING' '--expect' 'FAILED tests/unit/test_host_proof_evidence.py' '--frozen-copy' 'tests/unit/test_host_proof_evidence.py' 'c57b44a172b78b4c3c3ce5643cddf6ec413c6683' -- bash -c 'E:/ZCode/zaxby-hyperv-mcp/.venv/Scripts/python.exe -m pytest tests/unit/test_host_proof_evidence.py -q'
