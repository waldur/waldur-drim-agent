# Configuration

```yaml
waldur_api_url: https://waldur.example.com/api/
waldur_api_token: <token of the user named in the DR policy>
poll_interval: 30
openstack:
  cloud: overcloud          # an entry of clouds.yaml
  allowed_projects:         # required for backups: projects whose servers and volumes may be touched
    - <project id of the protected infosystem>
stores:
  - uuid: <the store's uuid in Waldur>   # or match by bucket alone
    bucket: drim-packages
    endpoint: http://127.0.0.1:3900      # required: where the agent reads and writes
    waldur_endpoint: http://far:3900     # optional: the endpoint Waldur names, when it differs
    region: garage
    access_key: <key id>
    secret_key: <secret>
    # kms_key_id: <key id>             # optional: the SSE-KMS key; unset, the bucket's default
# optional: the DRIM JSON schema manifests are checked against and each package
# ships in its representation-info. Defaults to the copy of the specification's
# schema bundled with the agent; null skips the check (see recovery.md, Schema)
# schema_path: /path/to/manifest.schema.json
```

`waldur_api_token` is the token of the agent's own Waldur account. What the
agent may do comes from that account's role on each infosystem: it claims
and reports only the operations of infosystems where it holds the
**DR service** role (`INFOSYSTEM.DR_SERVICE`, permission
`INFOSYSTEM.EXECUTE_DR_OPERATION`). Prefer a personal access token (`w_…`,
sent as a bearer token) bound to the infosystems it serves and limited to
that permission:

- as staff, `POST /api/personal-access-tokens/agent_user/` with the
  DR-service template creates a service account, gives it the role on the
  infosystem and returns a bound token; or
- add an existing user to the infosystem's team with the DR service role
  (Infosystem → Edit → Team) and let them create a personal access token
  bound to that infosystem.

A user's API token works too, with all of that user's rights.

The server and volume ids a backup works on come from Waldur, while the
agent's OpenStack credentials usually reach every project. Before snapshotting,
reading, stopping or starting anything, the agent looks each server and volume
up and refuses the whole backup (`precondition-failed`, nothing touched) unless
it belongs to one of `openstack.allowed_projects`. A recovery writes only into
its target's configured `project_id`; a scoped `cloud` landing elsewhere is
refused.

Waldur never hands out store credentials, so they live here. The agent only
ever uses the configured `endpoint` and `bucket`: a command naming another
bucket, or an endpoint other than `waldur_endpoint` (or `endpoint`), fails
with `precondition-failed` rather than being followed. The OpenStack
credentials come from `clouds.yaml` and must be able to snapshot the
infosystem's volumes and, for `quiesced`, stop and start its servers.

The agent doesn't encrypt packages itself yet. A backup to a store whose
encryption is `client-side` in Waldur is refused (`precondition-failed`, cause
`unsupported-operation`) before anything is touched, because the package would
be written in plain text.

With `sse-kms`, the agent asks the store to encrypt every object it writes
(`ServerSideEncryption: aws:kms`, with `kms_key_id` when set) and checks that
the store confirms it. A store that doesn't, for example one without SSE-KMS
that ignores the request, fails the backup with the same cause, and the
unconfirmed object is removed. Only then does the package record
`sse-kms`. Any other setting is recorded as `none`.


# Parallel disks

```yaml
parallel_disks: 4   # default; 1 exports disks one after another
```

Disks are exported (and, on restore, imported) this many at a time. Each
disk's work is mostly hashing and compression on the agent's host, so
parallel disks use separate cores, until Ceph, the network or the store is
the limit. Each disk also keeps two parts uploading, so the store sees up to
twice `parallel_disks` requests at once, and the agent holds about
3 × 64 MiB per disk in memory. Lower it to spare a busy Ceph cluster or
store.


## Logs

Set `log_file` to keep the agent's log across restarts: it is appended to,
never truncated, and rotated at `log_max_bytes` (default 50 MiB), keeping
`log_backups` (default 5) older files.

```yaml
log_file: /var/log/drim-agent/agent.log
log_max_bytes: 52428800
log_backups: 5
```

The log also goes to stderr. When the agent runs under `nohup` without
`log_file`, redirect with `>>`, not `>`: `>` truncates the previous log on
every restart, losing what an interrupted operation wrote.

```bash
nohup waldur-drim-agent -c drim-agent.yaml >> agent.log 2>&1 &
```
