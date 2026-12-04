PY ?= python3

.PHONY: bootstrap preflight lab-up lab-down lab-status baseline test test-integration

bootstrap:        ## install tools (apt + pip)
	./scripts/bootstrap.sh

preflight:        ## check privileges, tools, kernel features; record root-namespace baseline
	$(PY) scripts/preflight.py

lab-up:           ## build (or rebuild) the lab topology and start services
	$(PY) -m lab.cli up

lab-down:         ## stop services and delete all lab namespaces
	$(PY) -m lab.cli down

lab-status:
	$(PY) -m lab.cli status

baseline:         ## probe every flow and save evidence (run with the lab up)
	$(PY) -m lab.probe --save baseline

test:             ## unit tests (no privileges)
	$(PY) -m pytest -q tests/unit

test-integration: ## builds the lab, probes it, tears it down (root)
	$(PY) -m pytest -q tests/integration
