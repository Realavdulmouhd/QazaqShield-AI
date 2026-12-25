.PHONY: setup db demo-data train api web test test-backend test-frontend e2e lint up down

DB_URL ?= postgresql+psycopg://qazaqshield:devpass@localhost:5432/qazaqshield

setup:
	cd backend && uv sync
	cd frontend && npm ci

db:
	cd backend && QS_DATABASE_URL=$(DB_URL) uv run alembic upgrade head

# Loads demo rows into the Compose stack. The API refuses while QS_ENV in .env is production.
demo-data:
	docker compose exec -T api qazaqshield demo-data

train:
	cd backend && uv run python -m qazaqshield.ml.train --out ../models --data ../data/synthetic/corpus.jsonl --evaluation ../docs/evaluation.json

api:
	cd backend && QS_DATABASE_URL=$(DB_URL) uv run uvicorn qazaqshield.main:app --reload --port 8000

web:
	cd frontend && npm run dev

lint:
	cd backend && uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy src && uv run bandit -q -r src -ll
	cd frontend && npx tsc --noEmit

test-backend:
	cd backend && uv run pytest

test-frontend:
	cd frontend && npx vitest run

test: test-backend test-frontend

e2e:
	cd frontend && npx playwright test --trace off

up:
	docker compose up -d --build --wait

down:
	docker compose down
