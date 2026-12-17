PYTHON ?= python3
DEV_DEPS := ruff==0.17.7 pytest==9.2.0 "moto[apigateway,apigatewayv2,cloudformation]==5.2.7"

.PHONY: install lint test

install:
	$(PYTHON) -m pip install -e . $(DEV_DEPS)

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

test:
	$(PYTHON) -m pytest
