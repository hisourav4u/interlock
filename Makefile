BIN := $(HOME)/.interlock/bin/interlock

build:
	go build -o bin/interlock ./cmd/interlock

test:
	go test ./...

# Installs the binary and starter policy under ~/.interlock.
# Phase 2 moves these out of the agent's writable scope.
install: build
	mkdir -p $(HOME)/.interlock/bin $(HOME)/.interlock/policy
	cp bin/interlock $(BIN)
	@[ -f $(HOME)/.interlock/policy/interlock.rego ] || cp policy/interlock.rego $(HOME)/.interlock/policy/interlock.rego
	@echo "installed: $(BIN)"
	@echo "policy:    $(HOME)/.interlock/policy/interlock.rego"

.PHONY: build test install
