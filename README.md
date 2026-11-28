# DRIM disaster-recovery agent

A DR service for Waldur infosystems that runs next to the cloud (for
example, on an OpenStack director). It executes the DR operations Waldur
assigns to its user and reports back over the DRIM §9 protocol. The disks go
straight from the cloud to a package store the agent can reach, never through
Waldur.

## How it works

1. In Waldur, the agent's account is a **DR service** in the infosystem's
   team, and the infosystem's DR policy names a package store. Waldur runs no
   DR operation itself: every backup, validation and recovery waits for the
   agent.
2. A backup requested in Waldur waits as a `pending` operation. The agent
   polls `/api/infosystem-dr-operations/`. Fetching an operation claims it
   for the agent's user.
3. The agent reads the command (`…/command/`), which carries the frozen
   manifest and the store (without credentials), and executes it:
   - one Cinder snapshot per volume, all together; with `quiesced`, the VMs
     are powered off first and started again in boot order;
   - each snapshot read into the package, through sha256 and gzip into a
     multipart upload: straight from Ceph RBD when `rbd` is configured (see
     [docs/ceph-rbd.md](docs/ceph-rbd.md)), otherwise through a temporary volume, Cinder's upload-to-image
     (raw) and Glance;
   - the manifest, representation information, `index.json` and a BagIt
     checksum list.
4. Every step is reported as an event (`accepted`, `started`, `progress`,
   `package-stored`, `completed`, or `failed`/`aborted`). Waldur registers
   the package from the `package-stored` event. While a disk is read, a
   `progress` event every 10 seconds says which component and artifact, the
   step (`preparing`, `reading`, `stored`, `finalizing`), and bytes and disks
   done. Events name only manifest components and package paths, never
   volume ids, pools or hosts. A post that fails to reach Waldur is retried,
   which is safe: Waldur ignores an event whose `seq` it already has.

Temporary snapshots, volumes and images are deleted on every exit path. An
abort requested in Waldur stops the run before the next disk. An operation
found still running (or waiting at a gate) when the agent starts was
interrupted, and is reported failed.

## Installing

On the host that reaches the cloud's APIs (and, for `rbd`, the Ceph
cluster), with Python 3.9 or newer:

```bash
pip install waldur-drim-agent
waldur-drim-agent -c drim-agent.yaml --once
```

The agent needs a Waldur account that is a DR service in the team of each
infosystem it serves, and a token for it (a personal access token bound to
those infosystems works). See [docs/configuration.md](docs/configuration.md) for creating it.

## Configuration

A minimal `drim-agent.yaml`:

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
# optional: the DRIM JSON schema, shipped in each package's representation-info;
# it must define spec.gates (see Recovery → Schema)
schema_path: /opt/drim-spec/schema/drim-v1beta1.json
```

The agent only touches servers and volumes in `openstack.allowed_projects`,
and only the configured stores. [docs/configuration.md](docs/configuration.md)
covers the token, these safeguards, parallel disks and logs.

## Running

```bash
waldur-drim-agent -c drim-agent.yaml          # poll every poll_interval
waldur-drim-agent -c drim-agent.yaml --once   # one poll, then exit
```

## Documentation

- [Configuration](docs/configuration.md): the agent's account and token,
  stores, safeguards, parallel disks, logs
- [Reading disks from Ceph RBD](docs/ceph-rbd.md): full and incremental
  exports straight from the cluster
- [Validation](docs/validation.md): restoring a package in isolation, the
  checks, signed evidence
- [Recovery](docs/recovery.md): what a recovery does, base images, gates,
  failure and cleanup
- [Break-glass recovery without Waldur](docs/offline-recovery.md): listing,
  verifying and recovering packages from the store alone
- [Why an operation failed](docs/failures.md): failure causes and finding an
  incident in the log; the [protocol proposal](https://github.com/waldur/drim-spec/blob/main/proposals/0001-failure-causes.md)

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

## License

MIT; see [LICENSE](LICENSE).
