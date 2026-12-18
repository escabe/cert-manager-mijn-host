# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build \
    -trimpath \
    -ldflags="-s -w -X github.com/escabe/cert-manager-mijn-host/pkg/mijnhost.Version=${VERSION}" \
    -o /out/webhook .

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/webhook /webhook

USER 65532:65532
ENTRYPOINT ["/webhook"]
