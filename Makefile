.PHONY: setup ml-train api-dev web-dev test lint build-web

setup:
	uv venv .venv && uv pip install --python .venv/bin/python -e ./ml -e "./services/api[dev]"
	cd apps/web && npm install

ml-train:
	.venv/bin/python -m sentinel_ml.train --n-rows 50000 --output-dir ml/artifacts

api-dev:
	cd services/api && PYTHONPATH=.:../../ml/src ../../.venv/bin/uvicorn app.main:app --reload --port 8000

web-dev:
	cd apps/web && npm run dev

build-web:
	cd apps/web && npm run build

lint:
	.venv/bin/ruff check services/api/app ml/src tests

test:
	.venv/bin/pytest tests -v
