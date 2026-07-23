BINARY := codeaudit

.PHONY: build test vet fmt fmt-check clean samples

build:
	go build -o $(BINARY) .

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

fmt-check:
	@out="$$(gofmt -l .)"; \
	if [ -n "$$out" ]; then \
		echo "not gofmt-formatted:"; echo "$$out"; exit 1; \
	fi

clean:
	rm -f $(BINARY) *.codeaudit.json

samples:
	bash scripts/generate_test_samples.sh
