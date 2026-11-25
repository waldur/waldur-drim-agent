# §9.7 Failure causes (proposal)

A `failed` event names a `reasonCode` from §9's fixed list, and nothing else
says why. An operator watching the controller sees only a status. This
section adds an **enumerated cause**, references to names the manifest
already carries, and an opaque **incident** reference. All of it stays inside
the §9.5 boundary: no free text, no ids, no addresses, no host names, no
exception text.

## Event shape

`failed` and `aborted` events MAY carry, in their `detail` object:

```json
{"event": "failed", "reasonCode": "precondition-failed",
 "detail": {"cause": "target-not-configured", "profile": "lab-dr-tenant",
            "incident": "a12c8152-0007"}}
```

- `cause`: one of the causes below; REQUIRED when `detail` is present
- `component`: a component name from the manifest
- `artifact`: a package path (`snapshots/vm/db-1/disk-0`, `index.json`, `manifest.yaml`)
- `gate`: a recovery gate id (§9.6), or, for a startup gate, the name of its target component
- `profile`: a target profile name (§10)
- `resource`: `compute`, `volume`, `image`, `network`, `store` or `quota`
- `limit`: the quota hit: `instances`, `cores`, `ram`, `volumes`, `gigabytes`, `snapshots`, `ports`,
  `networks`, `subnets`, `routers`, `floating-ips`, `security-groups`, `security-group-rules`,
  `key-pairs`
- `incident`: `<first 8 characters of the task id>-<4-digit counter>`

A controller MUST drop any other key, and any value that is not a manifest
name, package path, gate id, profile name or enumerated value. A DR service
MUST NOT put exception text in an event. It SHOULD log the full error, with
its traceback, under the incident reference, so that an operator holding
the reference can find it in the DR service's own log.

## Causes

A cause belongs to exactly one reason code.

### `precondition-failed`

- `target-not-configured`: no recovery or validation target for this profile or operation; a mapped
  network unusable. References: `profile`, `resource`.
- `project-not-allowed`: a server or volume outside the DR service's allowed projects, or a target
  scoped elsewhere. References: `component`, `resource`.
- `store-mismatch`: the command names another bucket or endpoint than the configured store.
  References: `resource: store`.
- `store-not-configured`: no credentials or endpoint for the command's store. References: `resource:
  store`.
- `profile-missing`: a recover command names no profile
- `signing-key-missing`: no usable signing key for evidence the operation must sign
- `schema-invalid`: the command's manifest or parameters are malformed (no VM, gates malformed, a
  bad revision name). References: `component`.
- `dependency-cycle`: the `depends-on` edges form a cycle (§6.4)
- `unsupported-operation`: the DR service cannot perform this operation
- `startup-gate-refused`: a startup gate that cannot be honoured: a `script` check, no target, a
  target that does not boot first. References: `component` (dependent), `gate` (target).
- `startup-gate-failed`: a startup gate did not pass within `timeoutSeconds` (§6.4 requires
  `precondition-failed`). References: `component` (dependent), `gate` (target).
- `probe-image-unusable`: the probe image is missing, ambiguous, foreign or inactive; or none is
  configured. References: `resource: image`.
- `flavor-unavailable`: no flavor on the target meets a component's requirements. References:
  `resource: compute`.
- `package-missing`: the store holds no (complete) package of the named revision

### `validation-failed`

- `index-mismatch`: `index.json` does not match the expected checksum, or names a path outside the
  package. References: `artifact: index.json`.
- `index-identity-mismatch`: `index.json` is of another infosystem or revision. References:
  `artifact: index.json`.
- `artifact-mismatch`: an artifact's size or SHA-256 (compressed or raw) differs from the index.
  References: `artifact`.
- `artifact-missing`: an artifact the index or manifest names is not in the store. References:
  `artifact`.
- `manifest-invalid`: the package's manifest is missing or unusable. References: `artifact:
  manifest.yaml`.

### `storage-error`

- `store-unreachable`: the store cannot be reached, or fails a read. References: `resource: store`.
- `store-denied`: the store refuses the credentials. References: `resource: store`.
- `object-missing`: an object the operation reads is not there. References: `resource: store`.
- `upload-failed`: writing the package failed. References: `resource: store`.

### `input-timeout`

- `gate-timed-out`: the DR service gave up waiting at a recovery gate; the controller normally fails
  the operation itself first (§9.6). References: `gate`.

### `internal-error`

- `cloud-api-error`: a cloud API call failed, or a resource went to an error state. References:
  `resource`, `component`.
- `quota-exceeded`: the target's quota refused a resource. References: `resource`, `limit`.
- `boot-timeout`: a server did not become active in time. References: `component`.
- `boot-failed`: a server's console shows a failed boot. References: `component`.
- `guest-unreachable`: the guest or probe needed for a check could not be reached. References:
  `component`, `gate`.
- `image-upload-failed`: streaming a disk into the image service kept breaking off. References:
  `component`, `artifact`.
- `unexpected`: anything else; the incident leads to the log

### `aborted` (on the `aborted` event)

- `abort-requested`: the controller asked the operation to stop
- `interrupted`: the DR service restarted or was signalled mid-operation
- `operator-abort`: an operator stopped an offline (break-glass) run
