#!/bin/sh
# Single command for the R10 evidence chain (Linux). Usage, from the repository root:
#   experiments/regtest_p2mr_pq/reproduce.sh WORK_DIR [LOG_DIR]
# WORK_DIR holds downloads and builds (outside the repository, or under the ignored build/).
set -eu
cd "$(dirname "$0")/../.."
PYTHONPATH="experiments:protocol:cryptography" exec python3 -m regtest_p2mr_pq.reproduce "$@"
