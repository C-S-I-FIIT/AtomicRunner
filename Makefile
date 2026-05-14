PYTHON      := python3
VENV        := .venv
PIP         := $(VENV)/bin/pip
PY          := $(VENV)/bin/python
RESOURCES   := ./resources
ATOMICS_DIR := ./Atomics/Linux
STIX_URL    := https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
ART_REPO    := https://github.com/redcanaryco/atomic-red-team.git

setup: venv deps atomics stix layer env

venv:
	@[ -d "$(VENV)" ] || $(PYTHON) -m venv $(VENV)

deps: venv
	@$(PIP) install --upgrade pip -q
	@$(PIP) install -r requirements.txt -q

atomics:
	@if [ -z "$$(ls -A $(ATOMICS_DIR) 2>/dev/null)" ]; then \
		mkdir -p $(ATOMICS_DIR); \
		git clone --depth 1 $(ART_REPO) /tmp/_art_tmp; \
		cp -r /tmp/_art_tmp/atomics/* $(ATOMICS_DIR)/; \
		rm -rf /tmp/_art_tmp; \
	fi

stix:
	@[ -f "$(RESOURCES)/enterprise-attack.json" ] || curl -sL -o $(RESOURCES)/enterprise-attack.json $(STIX_URL)

layer:
	@[ -f "$(RESOURCES)/example.json" ] || cp $(RESOURCES)/base_layer.json $(RESOURCES)/example.json

env:
	@[ -f ".env" ] || printf "LLM_BASE_URL=http://localhost:11434\nLLM_API_KEY=ollama\nREPTOR_SERVER=https://localhost:8443\nREPTOR_TOKEN=CHANGE_ME\nREPTOR_DEFAULT_PROJECT_DESIGN=CHANGE_ME\n" > .env

run:
	@$(PY) cli.py

clean-results:
	@echo "Test Name,Exit Code,GUID,Output" > $(RESOURCES)/test_results.csv

clean-layer:
	@cp $(RESOURCES)/base_layer.json $(RESOURCES)/example.json

clean-cache:
	@find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true

clean: clean-results clean-layer clean-cache
