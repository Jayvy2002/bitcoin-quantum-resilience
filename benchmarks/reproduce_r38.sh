#!/bin/sh
# Single reproduction command for issue #38 prototype benchmarks (Linux).
# Usage, from the repository root:
#   benchmarks/reproduce_r38.sh [WORK_DIR] [OUT_DIR] [EXTRA_ARGS...]
# WORK_DIR holds downloads and builds (default: build/r38-work, git-ignored).
# OUT_DIR receives r38-prototype-bench.{json,csv,txt} (default: build/r38-out).
set -eu
cd "$(dirname "$0")/.."
WORK="${1:-build/r38-work}"
OUT="${2:-build/r38-out}"
if [ "$#" -ge 2 ]; then
    shift 2
elif [ "$#" -eq 1 ]; then
    shift 1
fi
PYTHONPATH=".:experiments:protocol:cryptography" exec python3 -m benchmarks.prototype_bench \
    --work "$WORK" --out-dir "$OUT" "$@"
