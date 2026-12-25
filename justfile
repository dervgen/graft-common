set shell := ["bash", "-euo", "pipefail", "-c"]

export GOTOOLCHAIN := "local"

default:
    @just --list

fmt:
    gofmt -s -w .

fmt-check:
    test -z "$(gofmt -s -l .)"

vet:
    CGO_ENABLED=0 go vet ./...

lint:
    CGO_ENABLED=0 golangci-lint run ./...

test:
    CGO_ENABLED=0 go test -count=1 ./...

test-race:
    CGO_ENABLED=1 go test -race -count=1 ./...

ssot-check:
    bash scripts/check-ssot-sync.sh

tokens-check:
    node design-tokens/gen-tokens.mjs --check

check: ssot-check tokens-check fmt-check vet lint test-race
