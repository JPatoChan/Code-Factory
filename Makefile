.PHONY: up down lint fmt test build

up:
	@test -f .env || cp .env.example .env
	docker compose up --build

down:
	docker compose down

lint:
	cd services/orchestrator && go vet ./... && test -z "$$(gofmt -l .)"
	cd services/remediation && ruff check . && ruff format --check .
	cd web && pnpm lint && pnpm format:check

fmt:
	cd services/orchestrator && gofmt -w .
	cd services/remediation && ruff check --fix . && ruff format .
	cd web && pnpm format

test:
	cd services/orchestrator && go test ./...
	cd services/remediation && pytest -q
	cd web && pnpm test

build:
	cd services/orchestrator && go build ./...
	cd web && pnpm build
