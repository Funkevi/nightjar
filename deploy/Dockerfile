# Container image for the agent. Build from the repo root after `make build`:
#   docker build -f deploy/Dockerfile -t nightjar:latest .
FROM gcr.io/distroless/static-debian12
COPY bin/nightjar /nightjar
COPY rules/ /etc/nightjar/rules/
ENTRYPOINT ["/nightjar", "run", "-rules", "/etc/nightjar/rules", "-json"]
