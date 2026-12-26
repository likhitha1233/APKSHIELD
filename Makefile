.PHONY: test

# Run the three Python test suites. Each service gets its own virtual
# environment (.venv-ai, .venv-orch, .venv-sandbox) because their pinned
# dependencies differ. The venv is created and requirements.txt installed on
# the first run only.
PYTHON ?= python3

test:
	test -x .venv-ai/bin/python || ($(PYTHON) -m venv .venv-ai && .venv-ai/bin/pip install -q -r services/ai-engine/requirements.txt)
	cd services/ai-engine && PYTHONPATH=. ../../.venv-ai/bin/python -m pytest -q
	test -x .venv-orch/bin/python || ($(PYTHON) -m venv .venv-orch && .venv-orch/bin/pip install -q -r services/orchestrator/requirements.txt)
	cd services/orchestrator && PYTHONPATH=. ../../.venv-orch/bin/python -m pytest -q
	test -x .venv-sandbox/bin/python || ($(PYTHON) -m venv .venv-sandbox && .venv-sandbox/bin/pip install -q -r services/android-sandbox/requirements.txt)
	cd services/android-sandbox && PYTHONPATH=. ../../.venv-sandbox/bin/python -m pytest -q
