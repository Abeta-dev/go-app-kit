.PHONY: all fmt-check test test-race cover test-integration lint vulncheck verify verify-release-baseline test-bash-compat tidy build couple decouple workspace-init install-hooks check-release-readiness tag-release clean help

all: fmt-check verify lint test-race vulncheck build

# Verify that all Go source files are formatted with gofmt
fmt-check:
	@UNFORMATTED="$$(gofmt -l $$(git ls-files '*.go'))"; test -z "$$UNFORMATTED" || (echo "❌ Unformatted tracked files:" && echo "$$UNFORMATTED" && exit 1)
	@echo "✅ All tracked Go files are formatted with gofmt."

test:
	go test -v ./...

test-race:
	go test -v -race ./...

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

test-integration:
	go test -tags=integration -v ./outbox/...

lint:
	golangci-lint run ./...

vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

verify:
	go mod verify

verify-release-baseline:
	./scripts/verify_release_baseline.sh

test-bash-compat:
	./scripts/test_bash_compat.sh

tidy:
	go mod tidy

build:
	go build -v ./examples/invoice_service

# Deprecated compatibility aliases. go.mod must remain replacement-free; use a
# caller-owned workspace (`make workspace-init`) for companion development.
decouple:
	@echo "DEPRECATED: go.mod is already decoupled and must not contain replace directives. Nothing to do."

couple:
	@echo "DEPRECATED: refusing to modify go.mod. Run 'make workspace-init' to use go-libs locally."

# Install git hooks to enforce release and pre-push verification
install-hooks:
	@git config core.hooksPath scripts/git-hooks || (mkdir -p .git/hooks && cp scripts/git-hooks/* .git/hooks/)
	@chmod +x scripts/git-hooks/* 2>/dev/null || true
	@echo "✅ Git hooks configured to scripts/git-hooks"

# Verify that the repository is completely ready for a release tag (usage: make check-release-readiness TAG=v0.3.2)
check-release-readiness:
	@if [ -z "$(TAG)" ]; then echo "❌ TAG is required. Usage: make check-release-readiness TAG=vX.Y.Z" >&2; exit 1; fi
	./scripts/check_tag_readiness.sh $(TAG)

# Check release readiness and create annotated git tags for root + nested submodules (usage: make tag-release TAG=v0.16.0 or TAG=mongo/v0.16.0)
tag-release: check-release-readiness
	git tag -a $(TAG) -m "Release $(TAG)"
	@if [ "$$(printf '%s' '$(TAG)' | grep -c '/')" -eq 0 ]; then \
		find . -mindepth 2 -name go.mod -not -path './.git/*' -not -path './examples/*' -not -path './vendor/*' | sort | while IFS= read -r gomod; do \
			submod="$${gomod#./}"; submod="$${submod%/go.mod}"; \
			subtag="$${submod}/$(TAG)"; \
			git tag -a "$${subtag}" -m "Release $${subtag}"; \
			echo "✅ Successfully created annotated submodule release tag $${subtag}."; \
		done; \
	fi
	@echo "✅ Successfully created annotated release tag $(TAG)."

# Clean build and test artifacts
clean:
	rm -f invoice_service examples/invoice_service/invoice_service coverage.out coverage.out.packages .packages coverage.txt coverage.html *.test
	@echo "✅ Cleaned build and test artifacts."

# Initialize multi-module Go workspace at parent directory without needing replace in go.mod
workspace-init:
	@cd .. && (go work init ./go-app-kit ./go-libs 2>/dev/null || go work use ./go-app-kit ./go-libs)
	@echo "Multi-module Go workspace configured in parent directory."
