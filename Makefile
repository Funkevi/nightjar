# Build inside Linux (the NightjarLab WSL distro, or any box with clang + Go).
GO      ?= go
BIN     := bin/nightjar
VMLINUX := bpf/vmlinux.h

.PHONY: all build generate vmlinux test lint clean run lab-up lab-down eval eval-scenarios eval-atomic eval-benign eval-overhead demo record console

all: build

vmlinux: $(VMLINUX)
$(VMLINUX):
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

generate: $(VMLINUX)
	cd internal/sensor && $(GO) generate ./...

build: generate
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o $(BIN) ./cmd/nightjar

test:
	$(GO) test ./...

lint: build
	./$(BIN) lint -rules rules

run: build
	sudo ./$(BIN) run -rules rules -alerts alerts.jsonl

# Desktop console: a Windows exe that drives the agent in WSL2, and the same
# program for Linux. Both are pure Go and cross-compile from anywhere.
console:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -H=windowsgui" -o dist/nightjar-console.exe ./cmd/nightjar-console
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o dist/nightjar-console-linux-amd64 ./cmd/nightjar-console

lab-up:
	docker compose -f lab/docker-compose.yml up -d --build

lab-down:
	docker compose -f lab/docker-compose.yml down -v

eval: eval-scenarios eval-atomic eval-benign eval-overhead

eval-scenarios: build
	sudo python3 eval/run_eval.py scenarios

eval-atomic: build
	sudo python3 eval/run_eval.py atomic

eval-benign: build
	sudo python3 eval/run_eval.py benign

eval-overhead: build
	sudo python3 eval/overhead.py

demo: build
	sudo bash demo/demo.sh

record: build
	sudo bash demo/record.sh

clean:
	rm -rf bin dist
