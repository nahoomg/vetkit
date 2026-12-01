GOLANGCI_LINT_VERSION := v2.15.0
TOOLS := $(CURDIR)/bin/tools
GOLANGCI_LINT := $(TOOLS)/golangci-lint

.PHONY: tools build test vet lint fmt check e2e sandbox-test

# Always reinstalls, so a version bump takes effect.
tools:
	GOBIN=$(TOOLS) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

# Installs on first use.
$(GOLANGCI_LINT):
	$(MAKE) tools

build:
	go build -o bin/vetkit ./cmd/vetkit

test:
	go test -race ./...

vet:
	go vet ./...

lint: $(GOLANGCI_LINT)
	$(GOLANGCI_LINT) run

fmt: $(GOLANGCI_LINT)
	$(GOLANGCI_LINT) fmt

check: vet lint test

e2e:
	go test ./internal/e2e -count=1 -v

sandbox-test:
	VETKIT_SANDBOX_TESTS=1 go test -count=1 -run Sandbox ./internal/sandbox/... ./internal/e2e/...
