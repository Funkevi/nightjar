#!/usr/bin/env bash
# Real benign workload for false-positive measurement. Everything here is
# ordinary admin / developer / web activity on the lab host and containers:
# no attack techniques. Runs in a loop until DURATION seconds have passed.
#
# Needs network access for apt and pip (real package downloads).
set -u
DURATION=${DURATION:-1800}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d /tmp/nj-benign.XXXX)
end=$(( $(date +%s) + DURATION ))
round=0

log() { printf '%s round=%d %s\n' "$(date +%T)" "$round" "$*"; }

while [ "$(date +%s)" -lt "$end" ]; do
  round=$((round + 1))

  log "web traffic (ApacheBench against the lab app)"
  ab -q -n 400 -c 8 'http://127.0.0.1:8080/?host=127.0.0.1' >/dev/null 2>&1

  log "package management in a fresh container"
  docker run --rm ubuntu:24.04 bash -c 'apt-get update -qq && apt-get install -y -qq --no-install-recommends jq tree >/dev/null && jq --version && tree --version' >/dev/null 2>&1

  log "python venv + pip install"
  python3 -m venv "$WORK/venv" >/dev/null 2>&1 && "$WORK/venv/bin/pip" install -q requests >/dev/null 2>&1
  "$WORK/venv/bin/python" -c 'import requests; print(requests.__version__)' >/dev/null 2>&1
  rm -rf "$WORK/venv"

  log "go build and test of nightjar itself"
  (cd "$ROOT" && GOFLAGS=-buildvcs=false /usr/local/go/bin/go build -o "$WORK/nj" ./cmd/nightjar && GOFLAGS=-buildvcs=false /usr/local/go/bin/go test ./internal/... ) >/dev/null 2>&1

  log "C build with make"
  mkdir -p "$WORK/c" && printf 'int main(void){return 0;}\n' > "$WORK/c/m.c" && printf 'all:\n\tcc -O2 -o m m.c\n' > "$WORK/c/Makefile"
  make -s -C "$WORK/c" >/dev/null 2>&1 && "$WORK/c/m"; rm -rf "$WORK/c"

  log "git operations"
  (cd "$WORK" && rm -rf repo && git init -q repo && cd repo && echo hi > a && git add a && git -c user.name=lab -c user.email=lab@lab commit -qm init && git log --oneline >/dev/null)

  log "admin commands"
  ps aux >/dev/null; ss -tanp >/dev/null; df -h >/dev/null; free -m >/dev/null; uptime >/dev/null
  journalctl -n 50 --no-pager >/dev/null 2>&1; systemctl list-units --no-pager >/dev/null 2>&1
  ls -la /etc /var/log >/dev/null; id; who >/dev/null; last -n 5 >/dev/null 2>&1
  tar czf "$WORK/etc.tgz" /etc/hostname /etc/os-release 2>/dev/null; rm -f "$WORK/etc.tgz"
  find /usr/share/doc -maxdepth 1 -name 'lib*' | head -20 >/dev/null

  log "container lifecycle"
  docker run --rm alpine:3 sh -c 'apk --version >/dev/null; wget -q -O /dev/null http://nj-web/ 2>/dev/null; echo ok' >/dev/null 2>&1
  docker exec nj-web sh -c 'apachectl -S >/dev/null 2>&1; php -v >/dev/null' >/dev/null 2>&1
  docker exec nj-victim sh -c 'ps aux >/dev/null; cat /etc/os-release >/dev/null; python3 -c "print(1)" >/dev/null'
  docker stats --no-stream >/dev/null 2>&1; docker images >/dev/null; docker logs --tail 5 nj-web >/dev/null 2>&1

  log "outbound HTTPS"
  curl -s -o /dev/null https://example.com; curl -s -o /dev/null https://pypi.org/simple/requests/

  log "compression and CPU work (stress-ng, 10s)"
  stress-ng --cpu 2 --timeout 10s --quiet >/dev/null 2>&1
done
rm -rf "$WORK"
log "done after $round rounds"
