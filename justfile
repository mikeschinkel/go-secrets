linter := "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0"

export GOWORK := "off"
export CGO_ENABLED := "0"

# List recipes
default:
    @just --list

# Tidy, test, lint and vet
ensure-valid: tidy test lint vet

# Run the tests in the test module
test:
    go build ./...
    cd test && go test -v ./...

# Run golangci-lint on the package and the test module
lint:
    go run {{linter}} run ./... --timeout=5m
    cd test && go run {{linter}} run ./... --timeout=5m

# Format code with gofmt
fmt:
    gofmt -s -w .

# Run go vet on the package and the test module
vet:
    go vet ./...
    cd test && go vet ./...

# Run go mod tidy (main + test)
tidy:
    go mod tidy
    cd test && go mod tidy

# Build the package
build:
    go build ./...

# Run all CI checks (vet, lint, test)
ci: vet lint test
    @echo "All CI checks passed!"
