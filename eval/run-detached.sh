#!/usr/bin/env bash
# Run evaluation suites one after another as a transient systemd unit, so they
# keep going after the launching shell goes away. (On WSL, keep one wsl.exe
# session open meanwhile: the distro shuts down when none is attached.)
#   sudo bash eval/run-detached.sh scenarios atomic benign overhead
#   journalctl -fu nj-eval      # follow; logs in /var/tmp/nj-eval-<suite>.log
set -eu
cd "$(dirname "$0")/.."
if [ "${NJ_DETACHED:-}" != 1 ]; then
  rm -f /var/tmp/nj-eval.done
  exec systemd-run --unit nj-eval --collect --working-directory="$PWD" \
    --setenv=NJ_DETACHED=1 --setenv=PATH="$PATH" ${DURATION:+--setenv=DURATION=$DURATION} \
    ${NJ_RULES:+--setenv=NJ_RULES=$NJ_RULES} ${NJ_RESULTS:+--setenv=NJ_RESULTS=$NJ_RESULTS} \
    bash "$PWD/eval/run-detached.sh" "$@"
fi
for s in "$@"; do
  echo "== $s $(date -u +%T)"
  sync; echo 3 > /proc/sys/vm/drop_caches || true
  if [ "$s" = overhead ]; then
    python3 eval/overhead.py > "/var/tmp/nj-eval-$s.log" 2>&1 || echo "$s failed"
  elif [ "$s" = atomic-v1 ]; then   # same tests, original 49-rule set
    NJ_RULES=eval/rules-v1 NJ_RESULTS=eval/results/rules-v1 python3 eval/run_eval.py atomic > "/var/tmp/nj-eval-$s.log" 2>&1 || echo "$s failed"
  else
    python3 eval/run_eval.py "$s" > "/var/tmp/nj-eval-$s.log" 2>&1 || echo "$s failed"
  fi
done
echo "$*" > /var/tmp/nj-eval.done
