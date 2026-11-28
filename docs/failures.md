# Why an operation failed

A `failed` event says why without free text (§9.5): its `detail` holds an
enumerated `cause`, references to names the manifest already carries, and an
`incident`:

```json
{"event": "failed", "reasonCode": "internal-error",
 "detail": {"cause": "quota-exceeded", "resource": "volume", "limit": "gigabytes",
            "incident": "a12c8152-0007"}}
```

References are `component`, `artifact` (a package path), `gate` (a gate id,
or a startup gate's target component), `profile`, `resource` (`compute`,
`volume`, `image`, `network`, `store`, `quota`) and `limit` (the quota
hit). Never an id, an address, a host name or the error's text. An `aborted`
event carries `cause` too: `abort-requested`, `interrupted` (the agent
restarted mid-operation) or `operator-abort` (Ctrl-C in an offline run).

- `precondition-failed`: `target-not-configured`, `project-not-allowed`,
  `store-mismatch`, `store-not-configured`, `profile-missing`,
  `signing-key-missing`, `schema-invalid`, `dependency-cycle`,
  `unsupported-operation`, `startup-gate-refused`, `startup-gate-failed`,
  `probe-image-unusable`, `flavor-unavailable`, `package-missing`
- `validation-failed`: `index-mismatch`, `index-identity-mismatch`,
  `artifact-mismatch`, `artifact-missing`, `manifest-invalid`
- `storage-error`: `store-unreachable`, `store-denied`, `object-missing`,
  `upload-failed`
- `input-timeout`: `gate-timed-out`
- `internal-error`: `cloud-api-error`, `quota-exceeded`, `boot-timeout`,
  `boot-failed`, `guest-unreachable`, `image-upload-failed`, `unexpected`

The [failure causes proposal](https://github.com/waldur/drim-spec/blob/main/proposals/0001-failure-causes.md) in the DRIM specification describes each one.

**Finding an incident.** The agent logs every failure at ERROR, with the
full error and its traceback, under the incident reference the event
carries:

```bash
grep -A40 'incident a12c8152-0007' /var/log/drim-agent/agent.log
```

An offline recovery's `report.json` holds the same in `outcome`
(`status`, `reasonCode`, `cause`, `detail`, `incident`).
