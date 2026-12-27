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

.PHONY: test-linux
# WO-653@v1: test an archived tree without sharing host build artifacts.
test-linux: ## Run the CI-equivalent Linux build and tests in Docker
	@set -eu; \
		export_dir=$$(mktemp -d /tmp/pastewatch-test-linux.XXXXXX); \
		trap 'rm -rf "$$export_dir"' EXIT; \
		git archive --format=tar -o "$$export_dir/source.tar" HEAD; \
		tar -xf "$$export_dir/source.tar" -C "$$export_dir"; \
		docker run --rm -v "$$export_dir:/work" -w /work $(SWIFT_LINUX_IMAGE) \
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
