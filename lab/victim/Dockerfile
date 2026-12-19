FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      procps python3 curl ca-certificates netcat-openbsd iproute2 util-linux \
      gcc libc6-dev libcap2-bin sudo cron passwd openssh-client \
    && rm -rf /var/lib/apt/lists/*
# A real key pair generated at build time, with its public half already in
# authorized_keys, as on a real server.
RUN mkdir -p /root/.ssh && chmod 700 /root/.ssh \
    && ssh-keygen -q -t ed25519 -N "" -C "lab@nightjar" -f /root/.ssh/id_ed25519 \
    && cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys \
    && chmod 600 /root/.ssh/authorized_keys
COPY sim/ /opt/sim/
WORKDIR /root
