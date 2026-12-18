MISE := $(shell command -v mise 2>/dev/null)

ifdef MISE
SHELL := $(MISE) exec -- /bin/bash
.SHELLFLAGS := -ec
endif

VERSION ?= 0.1.0
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
CC ?= cc
UNAME_S := $(shell uname -s)
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -D_GNU_SOURCE -D_POSIX_C_SOURCE=200809L -Isrc \
          -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2 \
          -Wstrict-prototypes -Wmissing-prototypes -Werror
CPPFLAGS += -DAPP_VERSION=\"$(VERSION)\" -DAPP_GIT_COMMIT=\"$(GIT_COMMIT)\"
ifeq ($(UNAME_S),Linux)
CFLAGS += -fstack-protector-strong -fPIE
LDFLAGS += -pie -Wl,-z,relro,-z,now
ifndef COVERAGE
CPPFLAGS += -D_FORTIFY_SOURCE=3
endif
endif

BUILD_DIR ?= build
BIN := bip39-dice
VALIDATION_CLI := $(BUILD_DIR)/entropy_cli
VALIDATION_PYTHON ?= $(if $(wildcard validation/.venv/bin/python),validation/.venv/bin/python,python3)
SRC := $(shell find src -name '*.c' ! -name 'main.c')
OBJ := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SRC))
APP_OBJ := $(BUILD_DIR)/main.o $(OBJ)
TEST_SRC := $(wildcard tests/test_*.c)
TEST_OBJ := $(patsubst tests/%.c,$(BUILD_DIR)/tests/%.o,$(TEST_SRC))

PREFIX ?= /usr/local
DESTDIR ?=
MINISIGN_KEY ?=
MINISIGN_PUBKEY ?= minisign.pub

.PHONY: all clean test test-pty validation validation-cli check lint format analyze sanitize \
        valgrind coverage fuzz checksums verify-checksums sign verify-signature \
        release dist install uninstall help

all: $(BIN)

$(BIN): $(APP_OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/main.o: src/main.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/tests/%.o: tests/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Itests -c $< -o $@

$(BUILD_DIR)/run_tests: $(TEST_OBJ) $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: $(BUILD_DIR)/run_tests
	./$(BUILD_DIR)/run_tests

$(VALIDATION_CLI): validation/entropy_cli.c $(OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ validation/entropy_cli.c $(OBJ) $(LDFLAGS) $(LDLIBS)

validation-cli: $(VALIDATION_CLI)

validation: $(VALIDATION_CLI)
	$(VALIDATION_PYTHON) validation/crosscheck.py --cli $(VALIDATION_CLI) $(VALIDATION_ARGS)

test-pty: $(BIN)
	@if command -v python3 >/dev/null 2>&1; then \
		python3 tests/test_pty.py; \
	else \
		echo "python3 not found; skipping pty test."; \
	fi

check: lint test
	$(MAKE) checksums
	$(MAKE) verify-checksums

format: format-prettier format-ruff format-clang

format-prettier:
	prettier -w '**/*.{md,json,js,mjs}'

format-ruff:
	ruff check --fix .
	ruff format .

format-clang:
	@if command -v clang-format >/dev/null 2>&1; then \
		find src tests validation -type f \( -name '*.c' -o -name '*.h' \) \
			-not -path 'validation/.venv/*' -not -path 'validation/node_modules/*' -print0 | \
			xargs -0 clang-format -i; \
		echo "Formatted C sources."; \
	else \
		echo "clang-format not found; skipping formatting."; \
	fi

lint: lint-prettier lint-ruff lint-clang-format lint-clang-tidy

lint-prettier:
	prettier -c '**/*.{md,json,js,mjs}'

lint-ruff:
	ruff check .
	ruff format --check .

lint-clang-format:
	@if command -v clang-format >/dev/null 2>&1; then \
		find src tests validation -type f \( -name '*.c' -o -name '*.h' \) \
			-not -path 'validation/.venv/*' -not -path 'validation/node_modules/*' -print0 | \
			xargs -0 clang-format --dry-run --Werror; \
	else \
		echo "clang-format not found; skipping format check."; \
	fi

# xargs appends file names at the end, so keep sources before the `--` that
# separates clang-tidy options from compiler options. cppcheck 2.17+ reports
# normalCheckLevelMaxBranches as information, which otherwise trips
# --error-exitcode even with no real findings.
lint-clang-tidy:
	@found=0; \
	if command -v clang-tidy >/dev/null 2>&1; then \
		found=1; \
		find src -type f -name '*.c' -print0 | \
			xargs -0 sh -c 'clang-tidy --quiet "$$@" -- -std=c11 -D_GNU_SOURCE \
				-D_POSIX_C_SOURCE=200809L -Isrc' sh; \
	fi; \
	if command -v cppcheck >/dev/null 2>&1; then \
		found=1; \
		cppcheck --enable=warning,style,performance,portability \
			--suppress=normalCheckLevelMaxBranches \
			--error-exitcode=1 --std=c11 -Isrc src; \
	fi; \
	if [ $$found -eq 0 ]; then echo "clang-tidy/cppcheck not found; skipping external lint."; fi

analyze:
	@if command -v scan-build >/dev/null 2>&1; then \
		scan-build --status-bugs $(MAKE) clean all; \
	else \
		echo "scan-build not found; skipping static analyzer."; \
	fi

sanitize:
	$(MAKE) BUILD_DIR=build-san \
		CFLAGS="$(CFLAGS) -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="$(LDFLAGS) -fsanitize=address,undefined" test

valgrind: $(BUILD_DIR)/run_tests
	@if command -v valgrind >/dev/null 2>&1; then \
		if [ "$$(ulimit -n)" -gt 65536 ] 2>/dev/null; then \
			echo "Lowering file descriptor limit to 65536 for valgrind."; \
			ulimit -n 65536; \
		fi; \
		valgrind --error-exitcode=1 --leak-check=full \
			--show-leak-kinds=all ./$(BUILD_DIR)/run_tests; \
	else \
		echo "valgrind not found; skipping."; \
	fi

coverage:
	$(MAKE) BUILD_DIR=build-cov COVERAGE=1 \
		CFLAGS="$(CFLAGS) --coverage -O0" \
		LDFLAGS="$(LDFLAGS) --coverage" test
	@if command -v lcov >/dev/null 2>&1; then \
		lcov --capture --directory build-cov --output-file build-cov/coverage.info; \
		lcov --summary build-cov/coverage.info; \
	else \
		echo "lcov not found; coverage data is in build-cov/*.gcda."; \
	fi

fuzz:
	@if command -v clang >/dev/null 2>&1; then \
		mkdir -p build; \
		clang -std=c11 -D_GNU_SOURCE -Isrc -Itests -fsanitize=fuzzer,address \
			tests/fuzz_dice.c src/io/input.c src/entropy/dice.c \
			src/crypto/sha256.c src/crypto/memzero.c \
			-o build/fuzz_dice; \
		./build/fuzz_dice -runs=1000; \
	else \
		echo "clang not found; skipping libFuzzer build."; \
	fi

checksums: $(BIN)
	sha256sum $(BIN) src/bip39/wordlist.c > SHA256SUMS

verify-checksums:
	sha256sum -c SHA256SUMS

sign: checksums
	@if command -v minisign >/dev/null 2>&1; then \
		if [ -n "$(MINISIGN_KEY)" ]; then \
			minisign -Sm SHA256SUMS -s "$(MINISIGN_KEY)"; \
		else \
			minisign -Sm SHA256SUMS; \
		fi; \
	else \
		echo "minisign not found. Install minisign to sign releases."; \
		exit 1; \
	fi

verify-signature:
	@if [ -z "$(MINISIGN_PUBKEY)" ]; then \
		echo "Set MINISIGN_PUBKEY to the pinned public key file."; \
		exit 1; \
	fi
	@if command -v minisign >/dev/null 2>&1; then \
		minisign -Vm SHA256SUMS -p "$(MINISIGN_PUBKEY)"; \
	else \
		echo "minisign not found."; \
		exit 1; \
	fi

release: all checksums sign

dist:
	mkdir -p dist
	tar -czf dist/bip39-dice-$(VERSION).tar.gz \
		--exclude=validation/.venv --exclude=validation/node_modules \
		--exclude=validation/__pycache__ \
		src tests validation docs tools Makefile README.md LICENSE NOTICE SECURITY.md \
		DESIGN.md TESTING.md .clang-format .clang-tidy \
		$(BIN)
	sha256sum dist/bip39-dice-$(VERSION).tar.gz > dist/SHA256SUMS

install: all
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(BIN) $(DESTDIR)$(PREFIX)/bin/$(BIN)
	install -d $(DESTDIR)$(PREFIX)/share/doc/bip39-dice
	install -m 0644 README.md SECURITY.md DESIGN.md TESTING.md LICENSE NOTICE \
		$(DESTDIR)$(PREFIX)/share/doc/bip39-dice/
	install -d $(DESTDIR)$(PREFIX)/share/doc/bip39-dice/docs
	install -m 0644 docs/*.md \
		$(DESTDIR)$(PREFIX)/share/doc/bip39-dice/docs/

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(BIN)
	rm -rf $(DESTDIR)$(PREFIX)/share/doc/bip39-dice

clean:
	rm -rf build build-san build-cov dist
	rm -f $(BIN) SHA256SUMS SHA256SUMS.minisig

help:
	@echo "Targets:"
	@echo "  all               build $(BIN)"
	@echo "  test              run unit and integration tests"
	@echo "  test-pty          optional pty test for the real password prompt"
	@echo "  validation        live cross-check against Python/JS BIP39 oracles"
	@echo "  validation-cli    build the test-only entropy_cli helper"
	@echo "  check             format-check + lint + test + checksums"
	@echo "  lint              clang-tidy/cppcheck if installed"
	@echo "  format            clang-format sources"
	@echo "  format-check      verify formatting"
	@echo "  analyze           scan-build if installed"
	@echo "  sanitize          ASan + UBSan test build"
	@echo "  valgrind          run tests under valgrind"
	@echo "  coverage          gcov/lcov coverage build"
	@echo "  fuzz              build and run libFuzzer harness with clang"
	@echo "  checksums         generate SHA256SUMS"
	@echo "  verify-checksums  verify SHA256SUMS"
	@echo "  sign              sign SHA256SUMS with minisign"
	@echo "  verify-signature  verify minisign signature"
	@echo "  release           build + checksums + sign"
	@echo "  dist              source tarball + checksum"
	@echo "  install           install binary and docs"
	@echo "  clean             remove build products"
