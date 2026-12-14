OPA ?= opa
REGO := $(shell find policies -name '*.rego')

.PHONY: all test fmt render check-render examples
all: fmt test check-render examples

test:
	$(OPA) test $(REGO) -v

fmt:
	$(OPA) fmt --fail --list policies

render:
	python3 scripts/render_templates.py

check-render:
	python3 scripts/render_templates.py --check

examples:
	OPA=$(OPA) python3 scripts/check_examples.py
