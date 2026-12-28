.PHONY: run migrate-up migrate-down sqlc test test-unit test-integration vet docker-build

GO ?= GOTOOLCHAIN=auto go

run:
	$(GO) run ./cmd/server

migrate-up:
	$(GO) run ./cmd/migrate up

migrate-down:
	$(GO) run ./cmd/migrate down

sqlc:
	$(GO) run github.com/sqlc-dev/sqlc/cmd/sqlc@latest generate

vet:
	$(GO) vet ./...

test-unit:
	$(GO) test -race -v ./internal/...

test-integration:
	$(GO) test -race -v ./test/...

test:
	$(GO) test -race -v ./...

docker-build:
	docker build -t member-service:local .
