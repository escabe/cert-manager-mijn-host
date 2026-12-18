IMAGE_NAME ?= ghcr.io/escabe/cert-manager-mijn-host
IMAGE_TAG ?= dev
VERSION ?= $(IMAGE_TAG)
CHART_DIR := deploy/cert-manager-mijn-host
RELEASE_NAME ?= cert-manager-mijn-host
NAMESPACE ?= cert-manager
OUT_DIR := _out

.PHONY: test test-conformance build vet helm-lint render-manifests docker-build clean

test:
	go test -race -v ./...

test-conformance:
	go test -tags=conformance -v .

vet:
	go vet ./...

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build \
		-trimpath \
		-ldflags="-s -w -X github.com/escabe/cert-manager-mijn-host/pkg/mijnhost.Version=$(VERSION)" \
		-o bin/webhook .

helm-lint:
	helm lint $(CHART_DIR)

render-manifests:
	@mkdir -p $(OUT_DIR)
	helm template $(RELEASE_NAME) $(CHART_DIR) --namespace $(NAMESPACE) > $(OUT_DIR)/rendered-manifest.yaml

docker-build:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE_NAME):$(IMAGE_TAG) .

clean:
	rm -rf bin $(OUT_DIR)
