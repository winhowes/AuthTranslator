.PHONY: fmt vet lint test race tidy docker precommit ci coverage check-coverage demo

PROFILE ?= coverage.out
EXAMPLES := ./app/auth/plugins/example ./app/metrics/plugins/example ./app/secrets/plugins/example ./cmd/integrations/plugins/example

GOFILES := $(shell find . -name '*.go' -not -path './.git/*')

fmt:
	gofmt -w $(GOFILES)

vet:
	go vet ./...
	go vet -tags example $(EXAMPLES)

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run; \
	else \
		echo "golangci-lint not installed, skipping"; \
	fi
test:
	go test ./...

demo:
	@go test -v -count=1 -run '^TestSlackExample$$' ./app

race:
	go test -race -shuffle=on -count=1 -tags example ./...

tidy:
	go mod tidy

# Use the release Dockerfile with a fresh Linux binary. Isolate the context
# from local credentials, coverage profiles and any existing host binary.
docker: export IMAGE ?= authtranslator:latest
docker:
	@set -eu; \
	image_dir=$$(mktemp -d); \
	trap 'rm -rf "$$image_dir"' EXIT; \
	cp Dockerfile "$$image_dir/"; \
	arch=$$(go env GOARCH); \
	CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$$image_dir/authtranslator" ./app; \
	docker build --platform "linux/$$arch" -t "$$IMAGE" "$$image_dir"

precommit: fmt vet lint

ci: precommit tidy
	$(MAKE) coverage

coverage:
	go test -coverprofile=coverage.out ./...
	$(MAKE) check-coverage PROFILE=coverage.out
	go test -tags example -coverprofile=examples.out $(EXAMPLES)
	$(MAKE) check-coverage PROFILE=examples.out

# Check every block. The rounded percentage can hide individual misses.
check-coverage:
	@awk 'NR > 1 { total += $$2; if ($$2 > 0 && $$3 == 0) { print "Uncovered", $$1; missed += $$2 } } \
		END { printf "%d of %d statements covered\n", total - missed, total; exit (total == 0 || missed != 0) }' "$(PROFILE)"
