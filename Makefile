.PHONY: format
format:
	gofmt -w -s internal/*.go internal/provider/*.go cmd/*.go

.PHONY: test
test:
	go test -v ./...

# Keep these versions in step with .github/workflows/ci.yaml.
GOLANGCI_LINT_VERSION := v2.12.2
GOVULNCHECK_VERSION := v1.6.0

# Unlike CI this reports the whole backlog, not just newly introduced issues.
.PHONY: lint
lint:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...

.PHONY: vulncheck
vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...
