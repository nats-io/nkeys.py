.PHONY: help clean deps format check test ci watch

help:
	@echo "Run make deps, make format, make check, make test or make ci"

clean:
	find src tests -name "*.py[co]" -delete

deps:
	uv sync --locked

format:
	uv run --locked yapf -i --recursive src/nkeys tests

check:
	uv run --locked yapf --recursive --diff src/nkeys tests
	uv run --locked flake8 --ignore=W391 src/nkeys
	uv run --locked mypy

test:
	uv run --locked pytest

ci: check test

watch:
	while true; do uv run --locked pytest -v -s -x; sleep 10; done
