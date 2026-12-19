#!/usr/bin/env bash
# One-time toolchain setup for the NightjarLab WSL2 distro (Ubuntu 24.04).
# Installs clang/LLVM + libbpf headers for the eBPF side, Go for the agent,
# Docker for the test lab, and the tools the evaluation scripts use.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -q
apt-get install -y -q --no-install-recommends \
  clang llvm libbpf-dev libelf-dev zlib1g-dev make gcc libc6-dev pkg-config \
  git curl ca-certificates jq python3 python3-yaml \
  docker.io docker-compose-v2 apache2-utils linux-tools-generic stress-ng sysstat iproute2 netcat-openbsd procps \
  asciinema python3-pyte python3-pil fonts-dejavu-core

# bpftool: Ubuntu's /usr/sbin/bpftool wrapper insists on a kernel-matched package,
# which doesn't exist for the WSL kernel. The generic build works on any kernel.
BPFTOOL=$(ls -1 /usr/lib/linux-tools-*/bpftool 2>/dev/null | sort -V | tail -1 || true)
if [ -n "${BPFTOOL}" ]; then ln -sf "${BPFTOOL}" /usr/local/bin/bpftool; fi

# Go (latest stable) into /usr/local/go.
if ! /usr/local/go/bin/go version >/dev/null 2>&1; then
  GO_VER=$(curl -fsSL 'https://go.dev/VERSION?m=text' | head -1)
  curl -fsSL "https://go.dev/dl/${GO_VER}.linux-amd64.tar.gz" -o /tmp/go.tgz
  rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz && rm -f /tmp/go.tgz
fi
cat > /etc/profile.d/go.sh <<'EOF'
export PATH=/usr/local/go/bin:/root/go/bin:$PATH
EOF

systemctl enable --now docker

# Keep per-program BPF run-time stats on, so the overhead benchmark can read them.
echo 'kernel.bpf_stats_enabled = 1' > /etc/sysctl.d/90-bpf-stats.conf
sysctl -q -p /etc/sysctl.d/90-bpf-stats.conf || true

echo "--- versions"
clang --version | head -1
/usr/local/go/bin/go version
bpftool version | head -1 || echo "bpftool missing"
docker --version
