# DRIM disaster-recovery agent

A DR service for Waldur infosystems that runs next to the cloud (for
example, on an OpenStack director). It executes the DR operations Waldur
assigns to its user and reports back over the DRIM §9 protocol. The disks go
straight from the cloud to a package store the agent can reach, never through
Waldur.

## How it works

1. In Waldur, an infosystem's DR policy uses the **agent** executor and names
   the agent's user and a package store.
2. A backup requested in Waldur waits as a `pending` operation. The agent
   polls `/api/infosystem-dr-operations/`. Fetching an operation claims it
   for the agent's user.
3. The agent reads the command (`…/command/`), which carries the frozen
   manifest and the store (without credentials), and executes it:
   - one Cinder snapshot per volume, all together; with `quiesced`, the VMs
     are powered off first and started again in boot order;
   - each snapshot read into the package, through sha256 and gzip into a
     multipart upload: straight from Ceph RBD when `rbd` is configured (see
     below), otherwise through a temporary volume, Cinder's upload-to-image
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
found still running when the agent starts was interrupted, and is reported
failed.

## Configuration

```yaml
waldur_api_url: https://waldur.example.com/api/
waldur_api_token: <token of the user named in the DR policy>
poll_interval: 30
openstack:
  cloud: overcloud          # an entry of clouds.yaml
stores:
  - uuid: <the store's uuid in Waldur>   # or match by bucket alone
    bucket: drim-packages
    endpoint: http://127.0.0.1:3900      # optional: how the agent reaches it
    region: garage
    access_key: <key id>
    secret_key: <secret>
# optional: the DRIM JSON schema, shipped in each package's representation-info
schema_path: /opt/drim-spec/schema/drim-v1beta1.json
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

Waldur never hands out store credentials, so they live here. The OpenStack
credentials come from `clouds.yaml` and must be able to snapshot the
infosystem's volumes and, for `quiesced`, stop and start its servers.

## Parallel disks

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

## Reading disks from Ceph RBD

When Cinder keeps volumes in Ceph, the agent can read each snapshot straight
from the pool instead of copying it through a temporary volume and Glance.

```yaml
rbd:
  pool: volumes
  # How to run rbd. The agent appends the export's arguments, for example
  # export-diff --no-progress volumes/volume-<id>@snapshot-<id> -
  command: [ssh, -o, BatchMode=yes, drim@ceph-client-host, "rbd --id drim"]
  mode: diff            # default; or: export
```

- **`mode: diff`** (the default) runs `rbd export-diff` from zero, which
  writes only the extents that hold data. The agent rebuilds the raw disk by
  filling the gaps with zeros, so the artifact is byte-identical to
  `rbd export` of the same snapshot and a restore needs nothing Ceph-specific.
  Verified on RHOSP 17.1 with external Ceph: the same SHA-256 for a 10 GiB
  root volume, with 1.67 GB crossing the network instead of 10.7 GB.
- **`mode: export`** runs `rbd export`, which sends the whole provisioned
  size, zeros included.

Compared with the OpenStack path, that is one read instead of three copies.
On the same lab a 10 GiB disk took about 6 minutes through Glance and about
2 minutes through `rbd export`. `export-diff` cuts what crosses the network
by about 85% more.

The command can run `rbd` where the agent runs, or on any host that reaches
the Ceph monitors and OSDs. On a TripleO overcloud the director usually does
not; controllers and computes do.

> **The Ceph account MUST be read-only.** A backup only reads, so give it
> nothing else:
>
> ```sh
> ceph auth get-or-create client.drim \
>     mon 'profile rbd' \
>     osd 'profile rbd-read-only pool=volumes'
> ```
>
> Never point the agent at the cloud's own account (`client.openstack`,
> `client.cinder`): those can write to and delete every volume, image and
> VM disk, which would make the DR service a way to destroy the data it
> exists to protect. Keep the keyring readable by the agent's user only
> (mode 0600).

## Validation

A `validate` operation restores a package revision into a **new tenant**,
checks it there, and deletes the tenant again (DRIM §8). The revision is the
command's `parameters.revision`, or the newest one in the store; the
manifest restored is the package's own `manifest.yaml`.

Each run makes a project of its own, `drim-val-<first 8 of the operation>`.
It gets quotas for exactly this run, networks with no router and no gateway
(`isolation: strict`), the components' security groups recreated from
`topology.securityGroups` (`remoteRef` mapped to the recreated groups), and
a throwaway Ed25519 keypair. Restoring into a tenant that never held the
infosystem is what shows the package restores anywhere.
`validation.project_id` names an existing project to use instead.

Four levels run in order, each timed, each made of checks that can fail:

1. **package**:
   - `index.json` against `parameters.indexChecksum` when Waldur sends it;
   - every small artifact's size and SHA-256;
   - the manifest against the DRIM schema (the one the package ships in
     `representation-info/`, else `schema_path`);
   - every disk's compressed and raw SHA-256, checked while it streams,
     decompressed, into a Glance image.

   Checksums are checked on the artifact before anything is restored (§8.1):
   volumes are made only once every disk has checked out, and a mismatch
   restores nothing. Glance's stored size is compared too, since a short raw
   import has no integrity check of its own.
2. **infrastructure**: a volume per disk; per VM a server booted from its
   root volume with the data volumes in disk order, on the smallest flavor
   that meets `requirements` (or `flavor_overrides`), level by level in
   `bootOrder`, with the run's keypair. Per VM:
   - `vm-running`: ACTIVE and booted, which means a console marker (a
     `login:` prompt, cloud-init's "finished", systemd's multi-user target)
     or SSH reachable. A kernel panic or emergency shell fails it.
   - `guest-access`: the guest took the run's key. cloud-init sees a new
     instance and adds it; a guest that does not is `inconclusive`, and so
     is every in-guest check on it.
   - `unit`: each systemd unit in `guest_units` is active.
   - `disks`: every disk is present at its size (`lsblk -b`).
   - `listening`: each port a positive check targets is listening.
3. **connectivity**:
   - each tcp check runs **from its source VM**, over SSH, so the restored
     security groups and their memberships apply exactly as at the source.
     A negative check (`expect: blocked`) passes only when the target is
     known to listen, from its own `listening` check or another source's
     successful flow. Otherwise it is `inconclusive`, never `passed`
     (§8.2a).
   - `isolation`: no restored VM reaches the source's floating addresses or
     gateways, or the `isolation_targets` outside.
4. **application**: the policy's `http`, `tcp` and `script` checks, run on
   the VM they name (`from`, `runOn`) or from the probe.

The in-guest checks run from one probe VM (`probe_image`, which needs
python3, ssh and cloud-init). It sits in a group that every restored port
admits, holds the run's private key in its user-data, and reports results on
its serial console. The key opens only this run's guests and dies with them.
Teardown runs on every exit path, including a failed check and an abort
(§8.3). Every resource carries the operation (name prefix
`drimv-<8 chars>-`, plus a description, metadata or image tag), and the
project its name and description, so what a dead run left can be removed:

```bash
waldur_site_drim_agent -c drim-agent.yaml cleanup --operation <operation uuid>
```

The agent also does this itself for a validation it finds interrupted when
it starts.

A failed check is still a completed operation, with verdict `failed`. The
operation fails only when the run itself breaks. The agent reports
`started` (stage `restore`), `progress` (stages `restore`, `verify`,
`cleanup`, with the same detail as a backup), then:

```json
{
  "event": "validation-summary",
  "revision": "2026-11-24T03-00-12Z",
  "verdict": "passed",
  "executed": 6,
  "checks": [
    {"level": "package", "name": "checksum", "verdict": "passed"},
    {"level": "package", "name": "manifest-schema", "verdict": "passed"},
    {"level": "infrastructure", "name": "vm-running db-1", "verdict": "passed", "modeAchieved": "preserve"},
    {"level": "infrastructure", "name": "guest-access db-1", "verdict": "passed"},
    {"level": "infrastructure", "name": "disks db-1", "verdict": "passed"},
    {"level": "infrastructure", "name": "listening db-1:5432", "verdict": "passed"},
    {"level": "connectivity", "name": "tcp web-1 -> db-1:5432", "verdict": "passed"},
    {"level": "connectivity", "name": "tcp db-1 -/-> web-1:22", "verdict": "inconclusive"},
    {"level": "connectivity", "name": "isolation db-1", "verdict": "passed"}
  ],
  "levels": [
    {"level": "package", "verdict": "passed", "durationSeconds": 212.4},
    {"level": "infrastructure", "verdict": "passed", "durationSeconds": 95.0},
    {"level": "connectivity", "verdict": "inconclusive", "durationSeconds": 71.2},
    {"level": "application", "verdict": "skipped", "durationSeconds": 0.0}
  ],
  "cloneSeconds": 402.7,
  "tornDown": true,
  "report": {
    "path": "validations/<operation>/report.json",
    "sha256": "…",
    "signatureAlgorithm": "ed25519",
    "publicKeyFingerprint": "SHA256:…"
  }
}
```

and `completed`. Names come from the manifest's components and checks: no
addresses, ids or hosts. `cloneSeconds` runs from the first resource made to
the end of teardown. Level times are wall-clock. The package level includes
streaming the disks into Glance, and the probes serve the connectivity and
application levels at once, so each of those levels is charged the probe
runs it took part in.

```yaml
validation:
  # project_id: <id>          # optional: an existing project instead of one per run
  domain_id: default          # where the per-run project is made
  member_role: member         # the agent user's role in it
  probe_image: Rocky 9
  probe_flavor: 1vcpu-2gb
  ssh_users: [rocky, cloud-user, almalinux, centos, ubuntu, debian, fedora]
  guest_units: {"*": [demo-listener]}      # per component name, or "*"
  isolation_targets: ["1.1.1.1:443", "8.8.8.8:53"]
  flavor_overrides: {}        # component name -> flavor
  addressing: source          # or: ephemeral (numbered from network_cidr)
  network_cidr: 10.199.0.0/24
  boot_timeout: 600
  guest_access_timeout: 300
  parallel_restores: 4        # default: parallel_disks
signing_key_path: /etc/drim-agent/signing.pem
```

The agent's OpenStack account must be able to create and delete projects and
assign roles (an admin), unless `project_id` is set.

### Signed evidence

Each run writes three objects next to the package it validated, under
`<infosystem>/<revision>/validations/<operation>/`. The package and its
`index.json` are never changed.

- `report.json`: the verdict, every level with its checks and durations, the
  package's index SHA-256 and revision, per-artifact results, per security
  group how many rules were restored faithfully, degraded (an unmapped
  literal CIDR) or dropped (§6.8a), clone time, teardown, producer, and start
  and finish times.
- `report.json.sig`: the raw 64-byte Ed25519 signature over the exact bytes
  of `report.json`.
- `report.json.pub`: the public key (PEM).

Without `signing_key_path` validations are refused (`precondition-failed`):
an unsigned report is no evidence. Make a key once, and register its public
half and fingerprint with Waldur:

```bash
openssl genpkey -algorithm ed25519 -out /etc/drim-agent/signing.pem
chmod 600 /etc/drim-agent/signing.pem
openssl pkey -in /etc/drim-agent/signing.pem -pubout -out signing.pub
```

Anyone holding the package can check a report without Waldur (OpenSSL 3):

```bash
openssl pkeyutl -verify -pubin -inkey report.json.pub -rawin \
    -in report.json -sigfile report.json.sig
```

Or in Python, with `cryptography`:

```python
from cryptography.hazmat.primitives.serialization import load_pem_public_key

key = load_pem_public_key(open("report.json.pub", "rb").read())
key.verify(open("report.json.sig", "rb").read(), open("report.json", "rb").read())
print("signature valid")  # verify() raises InvalidSignature otherwise
```

Check the key against the one you trust, not only against the
`report.json.pub` next to the report: anyone who can write to the store can
replace both. The fingerprint is `SHA256:` and the hex SHA-256 of the raw
32-byte public key, as `report.json` and Waldur show it:

```bash
openssl pkey -pubin -in report.json.pub -outform DER | tail -c 32 | sha256sum
```

## Running

```bash
waldur_site_drim_agent -c drim-agent.yaml          # poll every poll_interval
waldur_site_drim_agent -c drim-agent.yaml --once   # one poll, then exit
```
