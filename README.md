# cert-manager-mijn-host

> [!WARNING]
> The code in this repository was agentically written and has **not** been fully tested or vetted yet. Review it carefully and validate it in a non-production/staging environment before using it in production.

A [cert-manager](https://cert-manager.io) ACME DNS-01 webhook solver for [mijn.host](https://mijn.host).

It uses the mijn.host v2 single-record DNS endpoints so unrelated records (such as SPF) are preserved and concurrent ACME challenges (e.g., `example.com` and `*.example.com`) work safely without clobbering each other:

- **Present**: `POST https://mijn.host/api/v2/domains/{domain}/dns` ([`api-4585320`](https://mijn.host/api/doc/api-4585320))
- **CleanUp**: `DELETE https://mijn.host/api/v2/domains/{domain}/dns` ([`api-4293957`](https://mijn.host/api/doc/api-4293957))

## Features

- Supports both **Personal Access Tokens** (`mh_pat_…`, sent via `Authorization: Bearer`) and legacy **API keys** (sent via `API-key` header).
- Per-Issuer Secret reference (`apiKeySecretRef`) and optional TTL (`ttl`, default `60` seconds).
- Uses `ResolvedFQDN` and `ResolvedZone` so CNAME delegation works out of the box.
- Idempotent `Present` and `CleanUp` (handles duplicate `POST` and `DELETE` returning `404 Record not found`).
- Bounded retries with `Retry-After` handling for transient `429`, `502`, and `503` responses.
- Runs as a non-root container (`65532:65532`) with a read-only root filesystem and optional RBAC scoping via `secretNames`.

## Prerequisites

- Kubernetes cluster with [cert-manager](https://cert-manager.io/docs/installation/) installed.
- A domain managed by [mijn.host](https://mijn.host).
- A mijn.host Personal Access Token (recommended, created under *My account → API access*) or an existing API key.

## Installation

Install the webhook into the same namespace as cert-manager using Helm:

```bash
helm install cert-manager-mijn-host deploy/cert-manager-mijn-host \
  --namespace cert-manager \
  --set groupName=acme.mijn.host
```

To restrict which Kubernetes Secrets the webhook is allowed to read:

```bash
helm install cert-manager-mijn-host deploy/cert-manager-mijn-host \
  --namespace cert-manager \
  --set 'secretNames={mijn-host-api-key}'
```

## Usage

### 1. Create the API credential Secret

For a `ClusterIssuer`, create the Secret in the `cert-manager` namespace (or the namespace configured as `clusterResourceNamespace`). For a namespaced `Issuer`, create it in the same namespace as the `Issuer`.

```bash
kubectl create secret generic mijn-host-api-key \
  --namespace cert-manager \
  --from-literal=token="mh_pat_YOUR_TOKEN"
```

*(Legacy API keys work identically; the webhook automatically chooses `Authorization: Bearer` for `mh_pat_` tokens and `API-key` for legacy keys.)*

### 2. Create a ClusterIssuer (or Issuer)

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-staging
spec:
  acme:
    email: you@example.com
    server: https://acme-staging-v02.api.letsencrypt.org/directory
    privateKeySecretRef:
      name: letsencrypt-staging-account-key
    solvers:
      - dns01:
          webhook:
            groupName: acme.mijn.host
            solverName: mijn-host
            config:
              apiKeySecretRef:
                name: mijn-host-api-key
                key: token
              # Optional: DNS record TTL in seconds (default: 60)
              ttl: 60
              # Optional: override API base URL (default: https://mijn.host/api/v2)
              # apiURL: https://mijn.host/api/v2
```

### 3. Request a Certificate

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: example-com-tls
  namespace: default
spec:
  secretName: example-com-tls
  issuerRef:
    name: letsencrypt-staging
    kind: ClusterIssuer
  dnsNames:
    - example.com
    - "*.example.com"
```

## Configuration Reference

| Field | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `apiKeySecretRef.name` | Yes | — | Name of the Secret holding the mijn.host credential. |
| `apiKeySecretRef.key` | Yes | — | Key inside the Secret holding the token or API key. |
| `ttl` | No | `60` | TTL in seconds for created TXT records (`1`–`2147483647`). |
| `apiURL` | No | `https://mijn.host/api/v2` | Optional override for the mijn.host API v2 base URL. |

## Development & Testing

```bash
# Unit tests (no live credentials or cluster needed)
make test

# Vet and build binary
make vet build

# Lint and render Helm chart
make helm-lint
make render-manifests

# Build container image
make docker-build IMAGE_TAG=dev
```

### Live Conformance Tests

To run cert-manager's DNS-01 conformance suite against a real mijn.host domain (requires `etcd` and `kube-apiserver` test assets, e.g. via `TEST_ASSET_ETCD` / `TEST_ASSET_KUBE_APISERVER`):

1. Replace the placeholder value in `testdata/mijn-host/api-key.yaml` (do not commit real credentials).
2. Ensure `testdata/mijn-host/config.json` matches your Secret name and key.
3. Run:

```bash
TEST_ZONE_NAME=example.com. go test -tags=conformance -v .
```
