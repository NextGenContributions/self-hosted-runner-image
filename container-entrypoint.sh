#!/usr/bin/env bash
# Inside the per-job container. The JIT workload arrives via $JITCONFIG
# (single-job, minted on the host; the GH token never enters the container).
# Capture then UNSET it so job steps do not inherit it in their environment;
# it still appears in the listener's argv (/proc/<pid>/cmdline, readable by
# same-uid processes inside this disposable container) — accepted residual.
set -euo pipefail
cd "${RUNNER_DIR:-/opt/actions-runner}"
if [[ -n "${JITCONFIG:-}" ]]; then
  cfg="$JITCONFIG"; unset JITCONFIG
  exec ./run.sh --jitconfig "$cfg"
elif [[ $# -gt 0 ]]; then
  exec "$@"
else
  exec ./run.sh
fi
