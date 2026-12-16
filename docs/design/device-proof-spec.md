# Device proof and a device registry for `nats-iam-broker`

Draft spec, 2026-12-16, for an opt-in change to `jr200-labs/nats-iam-broker`, proposed as 1.9.0. Written to be handed to an implementing agent. Proposed home in the repo: `docs/design/device-proof-spec.md`, beside `user-projection-spec.md`.

Read at: broker `v1.8.1` (`0774075`); `nats-server` `v2.15.3`, the version the broker's tests embed; `nats-io/jwt/v2` `v2.8.3`; `nats.go` `v1.56.0`. Line numbers are at those versions.

## Summary

Two additions to the user projection, both opt-in:

1. **Device proof.** A client holds an Ed25519 key and signs the nonce the server sends each connection. The broker verifies the signature and gives the projection a verified `device.id`, a digest of the key.
2. **A device registry.** The broker reads the device's status from a JetStream key-value bucket at each admission, gives the projection `device.status`, and refuses a revoked device outright.

The broker only proves and reads. Whatever writes the registry decides when a device is enrolled or revoked; the projection's rules decide what each status may do.

## The case that prompted it

A user reads through a consumer named after them, granted as `READ-{{name()}}`, as `docs/design/user-projection.md` recommends: "Multiple connections for the same identity intentionally share that identity's consumer" (line 82). A person on a laptop and a phone then shares one consumer: each connection recreates it from where that device has read to, and cuts the other off. A grant cannot say "`READ-<name>-` and anything", because NATS matches wildcards on whole tokens only and a consumer's name is one token of the API subject; a wildcard over the whole name lets anyone pull from anyone's consumer.

Two needs follow from the same gap:

- revoking one lost device without revoking the person;
- a stolen ID or refresh token being worth nothing without a device the person has approved.

## What the broker does today

- **The projection reads only verified inputs.** "No CONNECT options, client name, client tags, IO functions or clock functions are exposed" (`docs/design/user-projection.md`, line 39). So nothing a client sends can tell two connections of one identity apart, which is right while nothing proves it.
- **The token request** (`TokenRequest`, `internal/broker/config.go:132`) carries `access_token`, `expires_in`, `id_token`, `refresh_token`, `token_type` and `traceparent`.
- **The audit event** (`publishAuditEvent`, `internal/broker/auth_callback.go:327`) records the account, user key, name, email, IdP, permissions and limits of each admission, but nothing that tells two of one identity's connections apart.

## What NATS already provides

- **A per-connection nonce.** The server sends a random nonce in `INFO`, in operator mode and whenever nkeys are configured, over TCP and WebSocket alike. The auth request carries it as `ClientInformation.Nonce` when the client signed it with its own credentials:

  ```go
  // If we have a sig in the client opts, fill in nonce.
  if claim.ConnectOptions.SignedNonce != _EMPTY_ {
      claim.ClientInformation.Nonce = string(c.nonce)
  }
  ```

  (`nats-server/server/auth_callout.go:428`). A sentinel's credentials sign it, so a deployment whose sentinel uses a JWT and seed, or an nkey, gets it; one whose sentinel uses a user and password does not.
- **Permission templates drop what a user lacks.** A scope entry naming `{{tag(k)}}` for a tag the user does not hold is dropped from an allow list, so tags can switch whole groups of permissions on and off.
- **Leader reads.** `$JS.API.STREAM.MSG.GET.<stream>` with `last_by_subj` is answered by the stream's leader, so a value just written is never read stale from a replica, unlike a direct get.
- **Cross-account service imports.** An account can export one JetStream API subject and the callout's account import it under a prefix, so the broker can read one stream of another account and nothing else.

One thing NATS does not provide: the server lists a callout-admitted connection without the issued credential's tags. `c.tags` is set only on the server's own JWT path (`server/auth.go:1185`); the callout builds its user with `buildInternalNkeyUser` (`server/accounts.go:4177`), which carries none. So a registry writer cannot close one device's connections by tag. It closes the identity's connections, and the registry refuses the revoked device when it reconnects.

## Design

### Configuration

```yaml
rbac:
  user_projection:
    name: id_token.sub
    max_claims_age: 1h
    device:
      required: true
      registry:
        bucket: DEVICES
        api_prefix: "$JS.users.API"
        timeout: 1s
    tags:
      - key: device
        values: 'device.status == "enrolled" ? [device.id] : nil'
        max_values: 1
      - key: unenrolled
        values: 'device.status != "enrolled" ? [device.id] : nil'
        max_values: 1
```

- `device.required`, default false: a connection proving no device is refused. If false, such a connection has no `device` facts, and a rule reading them sees a missing value, as for any absent claim.
- `device.registry`, optional:
  - `bucket`: the key-value bucket;
  - `api_prefix`: the JetStream API prefix it is reached at, `$JS.API` by default, or an imported prefix;
  - `timeout`: default 1s, at least 1ms, at most 10s. It should stay under the server's auth callout timeout.

  Without a registry, a proven device has `device.id` and no `device.status`.
- A per-IdP projection takes a `device` section the same way it takes the rest.

### What the client sends

Two fields join the token request:

| field | holds |
| --- | --- |
| `device_key` | the raw Ed25519 public key, 32 bytes, base64url without padding |
| `device_sig` | the signature, 64 bytes, base64url without padding, over the UTF-8 bytes of `nats-iam-broker/device/v1\n` followed by the nonce exactly as the server sent it in `INFO` |

The prefix keeps the key from signing anything but this proof. A token request captured from one connection fails on any other, whose nonce differs. How a client keeps its key is the client's concern; the broker sees only the public key and the signature.

### The device id

The first 16 bytes of `SHA-256(raw public key)`, in 32 lowercase hex characters: a valid subject token, fixed in length, so it can sit beside the name in a consumer name without one reading as another.

### The registry

The broker reads it; it never writes it.

- **Key:** `<identity>.<device>`, where `<identity>` is the first 16 bytes of `SHA-256(projected name)` in lowercase hex, so any name makes a valid key, and `<device>` the device id.
- **Value:** JSON. The broker reads only `status`: `pending`, `enrolled` or `revoked`. A writer may keep anything else beside it (a label, when, by whom).
- **No entry**, or the key-value store's delete or purge marker, gives `device.status` `new`.

### What the broker does

In `projectVerifiedUser`, after the ID token is verified and the user info fetched:

1. **Name.** Evaluate the name with `UserProjection.ProjectName(identity)`, which `Project` also uses, so the two cannot differ.
2. **Proof**, if the projection has a `device` section:
   - both fields absent: no device; refused as `DeviceMissing` if `required`;
   - one field without the other, either not base64url, a key not 32 bytes or a signature not 64: `DeviceMalformed`;
   - no nonce in the request, or `ed25519.Verify` false: `DeviceUnproven`;
   - otherwise, the device id.
3. **Status**, if there is a registry. A request on the broker's own connection to `<api_prefix>.STREAM.MSG.GET.KV_<bucket>`, body `{"last_by_subj":"$KV.<bucket>.<identity>.<device>"}`, in `timeout`:
   - an `error` with `err_code` 10037 (no message): `new`;
   - a message whose headers, decoded with nats.go's `DecodeHeadersMsg`, hold `KV-Operation: DEL` or `PURGE`: `new`;
   - a message whose data is JSON with `status` `pending` or `enrolled`: that status;
   - `revoked`: refused as `DeviceRevoked`, whatever the rules say;
   - other data, or a response that is neither: `RegistryMalformed`;
   - any other `error`, no responders, or no answer in time: `RegistryUnavailable`.
4. **Project.** `identity.Device` is `{"id": …, "status": …}` (`status` absent without a registry), and `Project` runs.

`device` is a verified input, as `id_token` is: the id by a signature over the server's nonce, the status by a store the config names. It does not shorten the credential, whose expiry is still the ID token's, its age bound's and the configured limits' earliest. Revoking takes effect when the writer closes the identity's connections, as a removed group does.

### Rules checked when the config loads

On load and reload, each refusing the config as an invalid projection is refused now:

- a rule reading `device` in a projection with no `device` section;
- `bucket` not a valid stream name token, `api_prefix` not a valid subject without wildcards;
- `timeout` out of bounds.

The name cannot read `device`, taking one of four fixed forms of `id_token.sub`; a test pins it.

### What it reaches

- **Tags**, through rules. `device.id` is always a valid token.
- **Bindings and templates** see `user`, built from the projection's output (`buildUserClaims`, `auth_callback.go:247`), so they see a device only as a tag a rule emitted. Nothing reads the raw fields.
- **The audit event** gains `device` and `device_status`.

### Logging

Through zap, as now:

- **On load and reload**, one `Info`, `device proof configured`, per projection with a `device` section, with `idp`, `required`, `bucket`, `api_prefix` and `timeout`.
- **Refusals** go through `recordProjectionRefusal`, unchanged, with `Namespace` `device` and:

  | Kind | Reason | Found |
  | --- | --- | --- |
  | `DeviceMissing` | `absent` | |
  | `DeviceMalformed` | `one_field`, `encoding`, `key_length` or `sig_length` | |
  | `DeviceUnproven` | `no_nonce` or `signature` | |
  | `DeviceRevoked` | `revoked` | |
  | `RegistryUnavailable` | `timeout`, `no_responders` or `jetstream_error` | the JetStream `err_code`, a number |
  | `RegistryMalformed` | `response`, `not_json` or `status` | |

- **With `log_sensitive` on**, one `Debug`, `device`, with `id` and `status`, on each admission with a device.
- **Never logged:** a key, signature or nonce, or a registry value. Nothing else is logged per admission; the audit event records each one.

### Metrics

Registered in `NewWithRegisterer`, under namespace `nats_iam_broker`:

| metric | type | labels | counts |
| --- | --- | --- | --- |
| `device_proofs_total` | counter | `idp`, `result`: `proven`, `absent`, `malformed`, `unproven` | each connection to a projection with a `device` section |
| `device_registry_reads_total` | counter | `idp`, `result`: `new`, `pending`, `enrolled`, `revoked`, `malformed`, `unavailable` | each registry read |
| `device_registry_read_duration_seconds` | histogram | `idp` | each read's time; buckets 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1 |

- Refusals also count in `user_projection_errors_total{idp, kind}`, as every projection refusal does.
- `idp` is the IdP's key, as `recordProjectionRefusal` labels it. No device id or name is ever a label.
- **Health is unchanged.** `/readyz` does not check the registry: an outage refuses device logins whether or not the broker reports ready, and the server routes callouts by subscription, not readiness. Alert on `device_registry_reads_total{result="unavailable"}` instead.

### Tracing

With the tracer `getTracer()` returns:

- **Two children of `auth.callout.verify_idp`**, where the projection runs:
  - `auth.callout.prove_device`, with `auth.device.result`, a proof result above;
  - `auth.callout.device_registry`, with `auth.device.status`, a read result above, `messaging.system` `nats`, and `messaging.destination.name` the request subject, which names the bucket, not the key.
- **On refusal**, the span's status is `Error`, with the kind as its message.
- **With `log_sensitive` on**, `auth.device.id` is added to both spans.
- `auth.callout.handle` gets `auth.device.status` on success.
- **No trace context goes on the registry request:** the server does not trace, so nothing reads it.
- **A client's `traceparent`** in the token request is still the parent.

### What it protects against

| someone holds | without it | with it, rules granting only `enrolled` devices | with it, rules granting any proven device |
| --- | --- | --- | --- |
| a person's ID or refresh token | their access, until it expires | a device the registry does not know: whatever the rules give `new` | their access, on a device the registry can list and revoke |
| a token request captured in flight | their access | nothing | nothing |
| a revoked device | | refused at every connection | the same |

It proves a client holds a key, not that the client is a managed device.

### Writing the registry: guidance for applications

Informative; the broker does none of it.

- Write values with `status` and whatever else the application keeps. Keep history if the bucket is the audit trail.
- To revoke: write `revoked`, then close the identity's connections through the system account (`$SYS.REQ.SERVER.PING.CONNZ` filtered by user, then `$SYS.REQ.SERVER.<id>.KICK` for each), and again once the auth callout timeout has passed, for a connection admitted while the write was in flight. The other devices reconnect and are admitted; the revoked one is refused.
- A refused client is told only `Authorization Violation`, not why, so it cannot tell revocation from any other refusal unless the application tells it.

### Client guidance

Informative.

- **Any client** must sign the nonce from `INFO` and put the proof in the token request before `CONNECT`, so it needs a hook that is given the nonce and returns the token.
- **Rust, `async-nats`:** `ConnectOptions::with_auth_callback` is given the nonce and is asynchronous; it can fill `Auth` with the sentinel's JWT, its signature of the nonce, and the token.
- **JavaScript, `nats.js`:** the authenticator is given the nonce but called synchronously (`new Connect(...)` calls `opts.authenticator(nonce)`, `@nats-io/nats-core` 3.4.0, `protocol.js:67`). A key that signs only asynchronously, as a non-extractable WebCrypto key does, can sign first if the client supplies its own socket through `wsFactory` and holds back the first `INFO` until it has signed.
- **Go, `nats.go`:** the integration test's client shows how; the docs give the example it uses.

## Implementation

### How to work

- Branch `feat/device-proof` from `master`. Conventional Commits, which commitlint enforces: `feat(user-projection): …` for the change.
- `gofmt` only the files you change. `make lint`, `make test` and `make test-integration` pass before each commit.
- Commit locally; do not push or open a pull request. The maintainer reviews, pushes and releases.
- No compatibility shims, flags or commented-out code. A configuration without `device` behaves as before, and the existing projection tests pass unchanged.
- For each test guarding a refusal, break the code, watch the test fail for the intended reason, and restore it.
- If the design cannot be built as written, stop and say why.

### Code, by file

All in `internal/broker` unless named.

- `config.go`: `TokenRequest` gains `` DeviceKey string `json:"device_key"` `` and `` DeviceSig string `json:"device_sig"` ``.
- `user_projection.go`:
  - `UserProjection` gains `` Device *DeviceProof `yaml:"device"` ``;
  - `DeviceProof{Required bool; Registry *DeviceRegistry}`;
  - ``DeviceRegistry{Bucket string; APIPrefix string `yaml:"api_prefix"`; Timeout Duration}``;
  - `VerifiedIdentity` gains `Device map[string]interface{}`;
  - `projectionSyntax.Visit` (line 168) accepts `device` beside `id_token`, `userinfo`, `idp`, `connection` and `server`;
  - `compile` applies the load rules;
  - `projectionEnvironment` adds `"device": identity.Device`;
  - `Project` adds `identity.Device` to the JSON its 64 KiB input bound weighs (line 316);
  - `ProjectName(identity VerifiedIdentity) (string, error)` is split out of `Project`, which calls it.
- `device.go`, new:
  - `proveDevice(key, sig, nonce string) (id string, refusal *ProjectionError)`;
  - `readDeviceStatus(ctx, nc *nats.Conn, registry *DeviceRegistry, name, id string) (status string, refusal *ProjectionError, elapsed time.Duration)`;
  - `registryKey(name, id string) string`.
- `user_projection_auth.go`: `projectVerifiedUser` takes `nc` and `m *metrics.Metrics`, and runs the four steps.
- `auth_callback.go`:
  - `verifyAndEnrich` takes `nc *nats.Conn` and passes it on;
  - `publishAuditEvent` adds `device` and `device_status` when present;
  - the parent span's attributes add `auth.device.status`.
- `internal/metrics/metrics.go`: the three collectors.

### Tests

In `internal/broker`:

- **The id.** A fixed key (RFC 8032's test 1), nonce and signature give a fixed id, and a fixed name a fixed registry key.
- **Each refusal**, from its own cause:
  - a missing field, and both missing with `required`;
  - bad base64, a 31-byte key, a 63-byte signature;
  - a signature over another nonce, one by another key, a request with no nonce.
- **Each registry answer**, from a stub responder on an embedded server:
  - no message, a `DEL` marker, a `PURGE` marker;
  - `pending`, `enrolled`;
  - `revoked`, refused with no rule reading `device.status`;
  - an unknown status, data that is not JSON, a response that is neither message nor error;
  - error 10059, no responders, no answer in time.
- **The load rules.**
- **Observability:**
  - each refusal increments `user_projection_errors_total` with its kind, and `device_proofs_total` or `device_registry_reads_total` with its result; the histogram observes each read;
  - with an observer zap core, no refusal's log holds a key, signature, nonce or id, and with `log_sensitive` the debug line holds the id;
  - with an in-memory span exporter, the two spans exist under `verify_idp` with their attributes, and without `log_sensitive` none holds the id.
- **The rest:** the audit event names the device and status; the credential's expiry is the same with a device as without; a config without `device` projects as before.

In `tests/integration`, on the embedded server in operator mode:

- The bucket is in a second account, exporting `$JS.API.STREAM.MSG.GET.KV_DEVICES`, which the callout's account imports under a prefix.
- A `nats.go` client signs the nonce and is admitted with `device:<id>`. With the scope entry `READ-{{tag(device)}}-{{name()}}`, two enrolled devices of one identity each create, read and delete their own consumer, and neither can touch the other's.
- A token request captured from one connection and replayed on another is refused.
- A new device is admitted with `unenrolled:<id>` only.
- Writing `revoked` refuses that device's next connection, while the other device's is admitted.
- **Measured:** the registry read's median and 99th percentile over 1,000 admissions, recorded in the work tracker.

### Docs

- `docs/design/user-projection.md`:
  - a section on devices: what the client sends and signs, the four steps, the registry's key and values, why `device` is a verified input, and that the sentinel must sign the nonce;
  - the trusted-inputs paragraph (line 39) lists `device`, and says its fields are read only through the proof;
  - the consumer section's example names the device in every consumer entry, and its sentence on shared consumers (line 82) says each device has its own.
- `docs/site/configuration.qmd`: `device`.
- `docs/site/metrics.qmd`: the three metrics.
- `docs/design/user-projection-work-tracker.md`: the change, its tests and the measured figures.
- `CHANGELOG.md` is release-please's; leave it.

### Done when

- [ ] Each part above built, and each test written, red-checked where it guards a refusal, and green.
- [ ] `make lint`, `make test` and `make test-integration` green.
- [ ] The docs written.
- [ ] Committed on `feat/device-proof`, not pushed.
