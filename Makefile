.NOTPARALLEL:

override VENV_DIR := .venv

ifneq ($(wildcard $(VENV_DIR)/bin/python),)
override PYTHON := $(VENV_DIR)/bin/python
else
override PYTHON := python3
endif

ifneq ($(wildcard $(VENV_DIR)/bin/ruff),)
override RUFF := $(VENV_DIR)/bin/ruff
else
override RUFF := ruff
endif

export MISE_AUTO_INSTALL := 0
export MISE_EXEC_AUTO_INSTALL := 0
export GOTOOLCHAIN := local
export GOFLAGS := -mod=readonly
export GIT_TERMINAL_PROMPT := 0
export GIT_PAGER := cat
export PAGER := cat
export PYTEST_DISABLE_PLUGIN_AUTOLOAD := 1
export AIRLOCK_IGNORE_LOCAL_CONFIG := 1
override PYTEST_ADDOPTS :=
export PYTEST_ADDOPTS

.PHONY: test test-prepare test-unit test-int test-e2e test-deploy build gen fmt

test:
	@$(MAKE) --no-print-directory test-prepare
	@$(MAKE) --no-print-directory test-unit
	@$(MAKE) --no-print-directory test-int
	@$(MAKE) --no-print-directory test-e2e

test-prepare:
	@test -z "$$(gofmt -l cmd internal tests)" || { echo "error: unformatted Go sources:"; gofmt -l cmd internal tests >&2; exit 1; }
	go vet ./...
	$(PYTHON) -I -B scripts/check_markdown_links.py --repository .
	@if command -v "$(RUFF)" >/dev/null 2>&1; then "$(RUFF)" format --check scripts tests && "$(RUFF)" check scripts tests; fi
	@if command -v seachart >/dev/null 2>&1; then seachart check --repository .; fi
	git --no-pager diff --check

test-unit:
	go test -race -count=1 -v ./internal/... -args -ginkgo.no-color

test-int:
	@if [ -d tests/integration ] && find tests/integration -name '*_test.go' | grep -q .; then \
		go test -race -count=1 -v ./tests/integration/... -args -ginkgo.no-color; \
	else \
		go test -race -count=1 -v ./cmd/... -args -ginkgo.no-color; \
	fi

test-e2e:
	@if [ -x "$(VENV_DIR)/bin/python" ]; then \
		$(VENV_DIR)/bin/python -m pytest --color=no --tb=short tests/e2e; \
	elif $(PYTHON) -c "import pytest" >/dev/null 2>&1; then \
		$(PYTHON) -m pytest --color=no --tb=short tests/e2e; \
	else \
		echo "error: pytest is unavailable; prepare $(VENV_DIR) with requirements.txt before running test-e2e" >&2; exit 2; \
	fi

test-deploy:
	@set -e; \
	if [ -n "$$AIRLOCK_TEST_INSTALLED_BINARY" ]; then \
		AIRLOCK_BIN="$$AIRLOCK_TEST_INSTALLED_BINARY"; \
	else \
		mkdir -p bin; \
		CGO_ENABLED=0 go build -trimpath -o bin/airlock ./cmd/airlock; \
		AIRLOCK_BIN="./bin/airlock"; \
	fi; \
	if command -v tide >/dev/null 2>&1; then \
		TMPDIR=/tmp tide check "$$AIRLOCK_BIN" --cli --source-root "$$(pwd -P)"; \
	fi; \
	AIRLOCK_SKIP_TIDE_CLI=1 $(PYTHON) -I -B scripts/verify_deploy_gate.py --binary "$$AIRLOCK_BIN" --source-root "$$(pwd -P)"

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/airlock ./cmd/airlock

gen:
	$(PYTHON) -I -B scripts/gen_skill_digest.py

fmt:
	gofmt -w cmd internal tests
	@if command -v "$(RUFF)" >/dev/null 2>&1; then "$(RUFF)" format scripts tests; fi
