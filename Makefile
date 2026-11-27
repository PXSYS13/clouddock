.PHONY: build test vet lint vuln sec bench fuzz fmt run clean cross

BINARY := clouddock
LDFLAGS := -s -w

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/clouddock

test:
	CGO_ENABLED=0 go test -count=1 -cover ./...

vet:
	CGO_ENABLED=0 go vet ./...

lint:
	staticcheck ./...

vuln:
	govulncheck ./...

sec:
	gosec -severity=medium -confidence=medium ./...

bench:
	CGO_ENABLED=0 go test -bench=. -benchmem ./internal/provider/crypt ./internal/provider/compress ./internal/provider ./internal/filter

fuzz:
	CGO_ENABLED=0 go test -fuzz=FuzzValidateRelPath -fuzztime=5s ./internal/provider/...
	CGO_ENABLED=0 go test -fuzz=FuzzParseSchedule -fuzztime=5s ./internal/scheduler/...
	CGO_ENABLED=0 go test -fuzz=FuzzCryptRoundTrip -fuzztime=5s ./internal/provider/crypt/...
	CGO_ENABLED=0 go test -fuzz=FuzzZstdCompressRoundTrip -fuzztime=5s ./internal/provider/compress/...
	CGO_ENABLED=0 go test -fuzz=FuzzHTMLIndexParse -fuzztime=5s ./internal/provider/httpmirror/...

fmt:
	gofmt -w .

run:
	go run ./cmd/clouddock

cross:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-windows-amd64.exe ./cmd/clouddock
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-windows-arm64.exe ./cmd/clouddock
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 ./cmd/clouddock
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 ./cmd/clouddock
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-darwin-amd64 ./cmd/clouddock
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64 ./cmd/clouddock

clean:
	rm -rf $(BINARY) $(BINARY).exe dist coverage.out
