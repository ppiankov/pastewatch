.DEFAULT_GOAL := help

# WO-653@v1: match the build-linux Swift version in .github/workflows/ci.yml.
SWIFT_LINUX_IMAGE := swift:5.9-jammy

# WO-792: default local CLI installation to the operator's user bin directory.
INSTALL_DIR ?= $(HOME)/.local/bin

.PHONY: help
help: ## Show this help message
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} /^[a-zA-Z_-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

.PHONY: bump
bump: ## Bump version: make bump VERSION=X.Y.Z
	@test -n "$(VERSION)" || (echo "Usage: make bump VERSION=X.Y.Z" >&2; exit 1)
	scripts/bump-version.sh $(VERSION)

# WO-693@v1: published-release verification is a read-only observer outside the release workflow.
.PHONY: verify-release
verify-release: ## Verify release artifacts: make verify-release VERSION=X.Y.Z
	bash scripts/verify-release.sh "$(VERSION)"

# WO-731@v2: the release publisher's failure and stale-write paths run without a real tap.
.PHONY: test-cask-publish
test-cask-publish: ## Test Homebrew cask publication against a fixture API
	bash scripts/test-publish-homebrew-cask.sh

# WO-732@v2: signing pipeline tests use only injected fixture tools and never contact release services.
.PHONY: test-sign-release
test-sign-release: ## Test the local signing pipeline with fixture tools
	bash scripts/test-sign-macos-release.sh

.PHONY: build
build: ## Build debug binary
	swift build

.PHONY: release
release: ## Build release binary
	swift build -c release

.PHONY: test
test: ## Run tests
	swift test

# WO-805@v2: bound image preparation and testing with one adjustable deadline.
TEST_LINUX_TIMEOUT ?= 1800

.PHONY: test-linux
# WO-653@v1: test an archived tree without sharing host build artifacts.
# WO-805@v2: keep host detection in a fixed shell even with command-line overrides.
test-linux: override SHELL := /bin/sh
test-linux: override .SHELLFLAGS := -c
test-linux: ## Run the Linux build and tests in Docker on a native Linux host
	@set -eu; \
		: '// WO-805@v2: refuse before any export or container operation.'; \
		case $$(uname -s) in \
			Darwin) echo "make test-linux runs on native Linux only; an emulated run can overload a Mac. Use a Linux machine or CI." >&2; exit 1 ;; \
			Linux) ;; \
			*) echo "test-linux requires Linux" >&2; exit 1 ;; \
		esac; \
		: '// WO-805@v2: derive the platform exclusively from the worker architecture.'; \
		case $$(uname -m) in \
			x86_64|amd64) platform=linux/amd64 ;; \
			aarch64|arm64) platform=linux/arm64 ;; \
			*) echo "Unsupported Linux architecture" >&2; exit 1 ;; \
		esac; \
		: '// WO-805@v2: reject invalid deadlines before starting a timer.'; \
		limit='$(subst ','"'"',$(value TEST_LINUX_TIMEOUT))'; \
		case $$limit in ''|*[!0-9]*|0*) echo "TEST_LINUX_TIMEOUT must be positive seconds" >&2; exit 1 ;; esac; \
		: '// WO-805@v2: require a valid core count and reserve half a single core.'; \
		cores=$$(getconf _NPROCESSORS_ONLN) || exit 1; \
		case $$cores in ''|*[!0-9]*|0*) echo "Invalid online CPU count" >&2; exit 1 ;; esac; \
		if [ "$$cores" = 1 ]; then cpus=0.5; else cpus=$$((cores - 1)); fi; \
		export_dir=$$(mktemp -d /tmp/pastewatch-test-linux.XXXXXX); \
		name=pastewatch-test-linux-$${export_dir##*.}; \
		: '// WO-805@v2: reap children and remove the container before its mount.'; \
		timer= client= container=; \
		cleanup() { \
			trap '' HUP INT TERM USR1; \
			if [ -n "$$timer" ]; then kill "$$timer" 2>/dev/null || :; wait "$$timer" || :; fi; \
			if [ -n "$$client" ]; then kill -KILL "$$client" 2>/dev/null || :; wait "$$client" || :; fi; \
			if [ -n "$$container" ]; then docker rm -f "$$name" >/dev/null 2>&1 || :; fi; \
			rm -rf "$$export_dir"; \
		}; \
		trap cleanup EXIT; \
		trap 'exit 1' HUP INT TERM; \
		: '// WO-805@v2: keep timeout diagnostics visible during silent image inspection.'; \
		exec 3>&2; \
		trap 'echo "test-linux exceeded $$limit seconds (TEST_LINUX_TIMEOUT)" >&3; exit 124' USR1; \
		git archive --format=tar -o "$$export_dir/source.tar" HEAD; \
		tar -xf "$$export_dir/source.tar" -C "$$export_dir"; \
		: '// WO-805@v2: cancel and reap sleep so completion closes the output pipe.'; \
		( : '// WO-805@v2: handle hangup even before the sleeper starts.'; \
			sleeper=; \
			trap 'if [ -n "$$sleeper" ]; then kill "$$sleeper" 2>/dev/null || :; wait "$$sleeper" || :; fi; exit 0' HUP TERM; \
			sleep "$$limit" & sleeper=$$!; wait "$$sleeper"; kill -USR1 $$$$ \
		) </dev/null >/dev/null 2>&1 & timer=$$!; \
		: '// WO-805@v2: use interruptible shell waits even for a stalled client.'; \
		docker_call() { \
			"$$@" & client=$$!; \
			status=0; wait "$$client" || status=$$?; client=; return "$$status"; \
		}; \
		: '// WO-805@v2: inspect locally and pull missing images for the native platform.'; \
		image='$(subst ','"'"',$(SWIFT_LINUX_IMAGE))'; \
		if ! docker_call docker image inspect --format '{{.Os}}/{{.Architecture}}' "$$image" >"$$export_dir/platform" 2>/dev/null; then \
			docker_call docker pull --platform "$$platform" "$$image"; \
			docker_call docker image inspect --format '{{.Os}}/{{.Architecture}}' "$$image" >"$$export_dir/platform"; \
		fi; \
		if [ "$$(cat "$$export_dir/platform")" != "$$platform" ]; then \
			echo "test-linux requires an image matching $$platform" >&2; exit 1; \
		fi; \
		: '// WO-805@v2: pin the checked platform and preserve the test exit status.'; \
		container=yes; \
		docker_call docker run --name "$$name" --platform "$$platform" --cpus "$$cpus" \
			-v "$$export_dir:/work" -w /work "$$image" \
			bash -c 'apt-get update -qq && apt-get install -y -qq curl >/dev/null && swift build --product PastewatchCLI && swift test'

.PHONY: run
run: build ## Build and run
	./.build/debug/pastewatch

.PHONY: clean
clean: ## Clean build artifacts
	swift package clean
	rm -rf .build release

.PHONY: lint
lint: ## Run SwiftLint
	swiftlint lint

.PHONY: fmt
fmt: ## Format code with SwiftFormat (if installed)
	@which swiftformat > /dev/null && swiftformat . || echo "swiftformat not installed"

.PHONY: app
app: release ## Build app bundle
	mkdir -p "release/Pastewatch.app/Contents/MacOS"
	mkdir -p "release/Pastewatch.app/Contents/Resources"
	cp .build/release/pastewatch "release/Pastewatch.app/Contents/MacOS/Pastewatch"
	cp Sources/Pastewatch/Resources/AppIcon.icns "release/Pastewatch.app/Contents/Resources/AppIcon.icns"
	@echo '<?xml version="1.0" encoding="UTF-8"?>' > "release/Pastewatch.app/Contents/Info.plist"
	@echo '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '<plist version="1.0"><dict>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '<key>CFBundleExecutable</key><string>Pastewatch</string>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '<key>CFBundleIconFile</key><string>AppIcon</string>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '<key>CFBundleIdentifier</key><string>com.ppiankov.pastewatch</string>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '<key>CFBundleName</key><string>Pastewatch</string>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '<key>CFBundlePackageType</key><string>APPL</string>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '<key>CFBundleShortVersionString</key><string>0.1.0</string>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '<key>LSMinimumSystemVersion</key><string>14.0</string>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '<key>LSUIElement</key><true/>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '<key>NSHighResolutionCapable</key><true/>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo '</dict></plist>' >> "release/Pastewatch.app/Contents/Info.plist"
	@echo "App bundle created at release/Pastewatch.app"

.PHONY: dmg
dmg: app ## Build DMG installer
	hdiutil create -volname "Pastewatch" -srcfolder release/Pastewatch.app -ov -format UDZO release/Pastewatch.dmg
	@echo "DMG created at release/Pastewatch.dmg"

.PHONY: build-cli
build-cli: ## Build CLI debug binary
	swift build --target PastewatchCLI

# WO-792: link the executable product and expose the CLI's installed name in the release directory.
.PHONY: release-cli
release-cli: ## Build CLI release binary
	swift build -c release --product PastewatchCLI
	ln -sfn PastewatchCLI .build/release/pastewatch-cli

# WO-792: replace the CLI atomically and verify the installed file is selected by PATH.
.PHONY: install
install: release-cli ## Install release CLI into INSTALL_DIR and check PATH
	@set -eu; \
		mkdir -p "$(INSTALL_DIR)"; \
		target="$(INSTALL_DIR)/pastewatch-cli"; \
		if [ -d "$$target" ]; then \
			echo "Cannot install: $$target is a directory" >&2; \
			exit 1; \
		fi; \
		tmp=$$(mktemp "$(INSTALL_DIR)/.pastewatch-cli.XXXXXX"); \
		trap 'rm -f "$$tmp"' EXIT; \
		cp .build/release/pastewatch-cli "$$tmp"; \
		chmod 755 "$$tmp"; \
		mv -f "$$tmp" "$$target"; \
		"$$target" --version; \
		resolved=$$(command -v pastewatch-cli || true); \
		if [ -z "$$resolved" ]; then \
			echo "Installed $$target, but pastewatch-cli was not found on PATH" >&2; \
			exit 1; \
		fi; \
		echo "PATH resolves pastewatch-cli to $$resolved"; \
		if [ ! "$$resolved" -ef "$$target" ]; then \
			echo "Installed $$target is shadowed by $$resolved" >&2; \
			exit 1; \
		fi

.PHONY: all
all: lint test release release-cli ## Run lint, tests, and build all releases
