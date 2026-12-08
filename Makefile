PYTHON ?= python3
.PHONY: test demo validate-falco

test:
	$(PYTHON) -m unittest discover -s lab/tests -v

demo:
	$(PYTHON) lab/demo.py

validate-falco:
	falco -c lab/config/falco-lab.yaml -V lab/config/falco-lab.rules.yaml
