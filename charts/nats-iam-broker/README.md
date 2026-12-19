# nats-iam-broker Helm Chart

A helm chart for deploying the nats-iam-broker application on kubernetes.

## Overview

This Helm chart installs the NATS IAM Broker, a native NATS decentralised auth-callout micro-service that manages identity and access for NATS deployments.

## Installation

To install the chart with the release name `my-iam-broker`:

```bash
helm repo add jr200 https://jr200.github.io/helm-charts/
helm install my-iam-broker jr200/nats-iam-broker
```

### Kubernetes Secrets

A set of credentials (secrets) must be mounted into the nats-iam-broker pod.
These credentials are:

- signing key for the MINT account
- user-creds for the MINT account's auth-callout user
- (optional) xkey for the auth-callout service to communicate with nats-server
- for each application account:
  - the public key
  - the signing key

Given a folder of secrets, the script below will create a K8s Secrets yaml in the expected format.

```
echo Creating kubernetes secrets...
curl  -fsSL https://raw.githubusercontent.com/jr200/nats-infra/refs/heads/main/scripts/k8s-make-nats-secrets.sh | bash -s -- <<secrets_folder>>
```

The generated `nats-secrets.yaml` can be uploaded to the nats-iam-broker target namespace.


## Configuration

See [values.yaml](values.yaml) for chart defaults and the [Helm guide](https://jr200-labs.github.io/nats-iam-broker/helm.html) for configuration and deployment settings.

Set broker configuration under `config.nats`, `config.service`, `config.idp`, and `config.rbac`. Set logging, metrics, and hot reload under `server`. For user projection and device proof, use `config.rbac.user_projection` or add `user_projection` to an entry in `config.idp`. [User projection and device proof](https://jr200-labs.github.io/nats-iam-broker/user-projection.html)

## Health and Readiness Probes

When `server.metrics` is `true`, the broker exposes health endpoints on the metrics port. The Helm chart configures Kubernetes probes automatically:

| Probe     | Path       | Description                                                                                         |
| --------- | ---------- | --------------------------------------------------------------------------------------------------- |
| Liveness  | `/healthz` | Returns `200` during startup or while connected to NATS, and `503` if the initialized NATS connection is down. Kubernetes restarts the pod on failure. |
| Readiness | `/readyz`  | Returns `200` when NATS is connected, at least one IDP verifier is ready, and the micro service endpoint is registered. Kubernetes removes the pod from service endpoints on failure. |

Both endpoints return JSON with a `status` field (`"ok"` or `"unavailable"`). The `/readyz` endpoint also includes a `checks` object with individual component status:

```json
{
  "status": "unavailable",
  "checks": {
    "nats": "disconnected",
    "idp_verifiers": "ready",
    "service": "registered"
  }
}
```

Broker readiness can recover when NATS reconnects. The device registry is outside the readiness check.
