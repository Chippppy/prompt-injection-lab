RUN ?= main

# Deterministic defence analysis: no GPU, under a minute.
demo:
	uv run injection-lab scripted --run-id demo --pilot

# Rebuild the results tables and chart from the committed run database.
reproduce:
	uv run injection-lab report --run-id $(RUN)

# Measure again from scratch (needs a GPU and the model files; see the README).
measure:
	uv run injection-lab scripted --run-id $(RUN)
	uv run injection-lab run --run-id $(RUN)
	uv run injection-lab report --run-id $(RUN)

test:
	uv run --extra dev ruff check .
	uv run --extra dev pytest -q

.PHONY: demo reproduce measure test
