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
those infosystems works). See [Running](#running).

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

## Configuration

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
the Ceph monitors and OSDs. The agent checks that the volume and snapshot ids
are Cinder UUIDs (a backup whose manifest names anything else is refused
before it starts) and shell-quotes every argument it appends, so each stays
one token when ssh hands the line to a remote shell.

On the Ceph host, pin the key to the one thing it may do with a
`ForceCommand` wrapper, so even a compromised agent cannot run anything else
there. In `~drim/.ssh/authorized_keys`:

```text
command="/usr/local/bin/drim-rbd-export",restrict ssh-ed25519 AAAA… drim-agent
```

and `/usr/local/bin/drim-rbd-export`:

```sh
#!/bin/sh
# Allow only: rbd export|export-diff --no-progress <pool>/volume-<uuid>@snapshot-<uuid> -
set -f
set -- $SSH_ORIGINAL_COMMAND
u='[0-9a-f]\{8\}-[0-9a-f]\{4\}-[0-9a-f]\{4\}-[0-9a-f]\{4\}-[0-9a-f]\{12\}'
[ "$#" -eq 5 ] || exit 1
case "$2" in export|export-diff) ;; *) exit 1 ;; esac
[ "$3" = "--no-progress" ] && [ "$5" = "-" ] || exit 1
echo "$4" | grep -qx "volumes/volume-$u@snapshot-$u" || exit 1
exec rbd --id drim "$2" --no-progress "$4" -
```

with `command: [ssh, -o, BatchMode=yes, drim@ceph-client-host, rbd]` in the
agent's `rbd` settings (the first word is ignored by the wrapper). On a TripleO overcloud the director usually does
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
   - the manifest against the DRIM schema at the configured `schema_path`
     (never the copy the package ships in `representation-info/`, which
     anyone who can write to the store could replace); `skipped` without it;
   - every disk's compressed and raw SHA-256, checked while it streams,
     decompressed, into a Glance image.

   Checksums are checked on the artifact before anything is restored (§8.1):
   volumes are made only once every disk has checked out, and a mismatch
   restores nothing. Glance's stored size is compared too, since a short raw
   import has no integrity check of its own.
2. **infrastructure**: a volume per disk; per VM a server booted from its
   root volume with the data volumes in disk order, on the smallest flavor
   that meets `requirements` (or `flavor_overrides`), level by level of the
   `depends-on` graph with `bootOrder` breaking ties (§6.4; a cycle is
   refused), stopping at the validation's `before-level` and
   `before-applications` gates as a recovery does (see Recovery → Gates),
   with the run's keypair. Per VM:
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
python3, ssh and cloud-init). Give the image by id where you can. A name is
accepted only when exactly one image has it, and either way the image must
be active and public or owned by the project the run works in; a shared or
community image, or a second image under the same name, is refused
(`precondition-failed`). The same rule holds for a recovery's probe. It sits in a group that every restored port
admits, holds the run's private key in its user-data, and reports results on
its serial console. The key opens only this run's guests and dies with them.
Teardown runs on every exit path, including a failed check and an abort
(§8.3). Every resource carries the operation (name prefix
`drimv-<8 chars>-`, plus a description, metadata or image tag), and the
project its name and description, so what a dead run left can be removed:

```bash
waldur-drim-agent -c drim-agent.yaml cleanup --operation <operation uuid>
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
runs it took part in. Time spent waiting at gates is left out of the level
times.

The command's `validate` gates (`spec.gates` with `operation: validate`)
stop the run as a recovery's stop a recovery (see Recovery → Gates):
`before-transfer` after the package's small artifacts checked out and
before the tenant is made, `after-restore`, `before-level`,
`before-applications`, `before-checks` before the probe runs the in-guest
checks, and `before-teardown` with the clone still running, for people to
inspect it. The tenant is deleted on every way out, a gate that timed out or
an abort at a gate included.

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

**Use the per-run project (the default), or a dedicated one nobody else can
reach.** The probe's user-data holds the run's private SSH key, and
cloud-init keeps user-data on the instance and in the metadata service for
as long as the probe exists: anyone with access to the project (or to the
probe's console and disks) can read it while the run lasts. With the default,
the project, the probe and the key are deleted at the end of every run.
`validation.project_id` must name a project used for validations only, with
no other members.

Inside the run, port security stays **on** for every restored port, even
where the source had it off (`portSecurity: false`): such a port gets an
allow-all security group instead, which keeps the source's "no filtering"
for traffic but keeps Neutron's anti-spoofing, so a restored guest cannot
take the probe's address and read its user-data. A recovery keeps the
captured setting for the system it hands over, and if any recovered port has
port security off it checks every startup gate from the probe itself, so the
run's key is never needed and no key goes into a recovered guest.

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

or let the agent print the fingerprint and public key of its configured
`signing_key_path`, as Waldur pins them, without contacting Waldur:

```bash
waldur-drim-agent -c drim-agent.yaml --print-fingerprint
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

## Recovery

A `recover` operation restores a package revision into a DR profile's
target and hands the system over, running (DRIM §8.3 `recovery` launch
mode). The command names the revision (`parameters.revision`, with its
`indexChecksum`) and the profile (`parameters.profile`, the profile's DRIM
name). The package's own `manifest.yaml` says what to restore; the command's
manifest adds the profiles and the gates (`spec.gates`, see Gates) as the DR
policy had them when the recovery was requested.

### Recovery configuration

```yaml
recovery:
  targets:
    dr-site-frankfurt:          # the profile's DRIM name (parameters.profile)
      project_id: <existing OpenStack project>   # or cloud: <clouds.yaml entry scoped to it>
      external_network: public  # optional: route the recreated subnets to it
      networks:                 # optional: attach to an existing network instead
        backend: dr-backend     #   manifest network -> target network (name or id)
      flavor_overrides:         # optional: component -> flavor
        db-1: m1.xlarge
      keep_on_failure: false    # keep what a failed or aborted run made
  # The probe that checks startup gates from inside the target: an image with
  # python3, bash, ssh and cloud-init, and a flavor for it. Required when the
  # manifest has tcp or http startup gates.
  probe_image: Rocky 9
  probe_flavor: m1.small
  boot_timeout: 600             # seconds a server has to boot
  gate_poll_interval: 15        # 10-30: how often a waiting run re-reads the command
  verify_first: false           # true: read every disk in full before anything is made
  parallel_restores: 4          # default: parallel_disks
```

Without `recovery`, or without a target for the command's profile, the
operation fails with `precondition-failed` before anything is made. The
agent's OpenStack account needs a role in the target project (or use
`cloud`). The project's quotas are not touched.

### What a recovery does

1. **Package.** `index.json` against `indexChecksum` and its own
   `infosystemId` and `revision` against the ones asked for (a byte-identical
   copy of another revision keeps the checksum, not its name), every small
   artifact's size and SHA-256, every disk present. With `verify_first`,
   every disk is also streamed through its compressed and raw SHA-256 here,
   reading the package twice. A mismatch fails the operation with
   `validation-failed` (the artifact in the event's detail) before anything
   is made in the target, and before anyone is asked to clear a gate.
   Without `verify_first` a corrupt disk is caught while it restores, and
   what was made is torn down.
2. **Gates `before-transfer`.**
3. **Transfer.** Each disk streams from the store into Glance, its SHA-256
   checked on the way (§8.1), then a volume is made from each, named
   `<component>-disk-<n>`.
4. **Gates `after-restore`.**
5. **Network.** Each manifest network is recreated under its own name with
   the captured CIDR and gateway, or with the profile's `subnet` for it
   (`from-profile` addressing), or replaced by the target's mapped network.
   Recreated subnets get a router to `external_network` when the target
   names one; without it they are unrouted and routing is part of the
   hand-over. Security groups are recreated under their own names with the
   captured rules, ingress and egress, `remoteRef` mapped to the recreated
   group and literal CIDRs mapped to the renumbered subnet where it moved.
   Each interface gets a port at its captured address when that is free
   and inside the subnet, else one from DHCP.
6. **Boot.** Servers, named after their components, boot level by level of
   the `depends-on` graph, `bootOrder` breaking ties (§6.4); a cycle is
   refused. Before a level boots, the startup gates on its edges must pass:
   the probe VM (on every network, in a group every recovered port admits
   while the run lasts) tries the gate's `target` (`tcp`: a connect;
   `http`: any 2xx/3xx) until it answers. `from: <component>` is honoured
   when that component boots in an earlier level: the probe then runs the
   check there over SSH with the run's throwaway key, which only that
   component's server is booted with. Otherwise, including `from:
   dr-service`, the probe checks from itself. A gate that does not pass
   within its `timeoutSeconds` (600 by default), or whose probe fails, fails
   the recovery with `precondition-failed`, the dependent component in the
   detail, and the dependent is never created (§6.4). `check: none` is
   logged and not waited for; a `script` gate is refused up front.
7. **Gates `before-level` and `before-applications` stop the boot.** A
   `before-level` gate with `level: n` stops once every component of levels
   1 … n−1 has booted and passed its startup gates, before any level-n
   component is created. Level 1 is the components that depend on nothing,
   level n those whose deepest `depends-on` chain is n−1 long. A gate whose
   level the manifest does not have stops after the last level, before the
   `before-checks` gates, and the agent logs (and records in the summary)
   that it did. The `before-applications` gates fall between two boot
   phases (§9.6), decided by each component's `role` (`web`, `application`, `database`,
   `storage`, `access`, `infrastructure`, `other`):
   1. first every component that is not `web` or `application` and whose
      dependency closure (everything it depends on, transitively) holds
      none: the databases, storage, a bastion over the database only;
   2. then the `before-applications` gates: a vault to unseal, a database
      to check, before anything connects to it;
   3. then the `web` and `application` components and everything that
      depends on them (a bastion over the web tier).

   Dependency order and startup gates hold within and across the phases: a
   startup gate from an application component to a database still holds
   the application until the database answers. Progress events say
   `step: booting` while a level boots and `step: waiting` while a startup
   gate waits. A manifest without any roles boots everything first and
   opens the `before-applications` gates after the last component booted;
   the agent logs a warning and the recovery's summary (and an offline
   report) records "manifest has no component roles; before-applications
   gates opened after every component booted". The agent does not run the
   application checks of a recovery: the `before-applications` gate is
   where people run or confirm them.

   Where a `before-level` gate and the `before-applications` gates fall
   between the same two components, the `before-level` gate waits first.
   A `before-level` gate also orders the boot: every component below its
   level boots before any at or above it, phases included. Where that
   would boot a component the applications do not need after an
   application component, the `before-applications` gates cannot stop where
   §9.6 puts them, and the recovery is refused before anything is made
   (`precondition-failed`, `unsupported-operation`, the gate in the
   detail).
8. **Gates `before-checks`, then `before-handover`.** The agent runs no
   application checks in a recovery, so the two follow each other once
   everything is up (and after any gate that stops after the last level).
9. **Hand-over.** The probe, its ports, the admit/control groups (taken off
   the recovered ports first), the run's key and the images are deleted.
   The recovered servers, volumes, ports, networks, router and security
   groups stay, running, and keep their `drim-recovery <operation>`
   description or `drim-operation` metadata as provenance. No floating IPs
   are allocated and DNS is not changed: cut-over is manual (§8.3).

### Base images (Ceph-backed Glance and Cinder)

Each disk is restored through a Glance image, and a volume is made from it.
Where Glance and Cinder share a Ceph cluster, that volume is a copy-on-write
**clone** of the image, so Glance refuses to delete the image (409) for as
long as the volume exists. Cinder has no API to flatten a volume, nor to
write a volume without an image, so the agent cannot avoid this from the
outside. At hand-over it therefore:

- deletes every image it can: on other backends, or where the deployment
  flattens clones, nothing is left;
- keeps an image Glance refuses to delete as part of the recovered system:
  renamed `<component>-disk-<n>-base` (beside the volume
  `<component>-disk-<n>`), tagged `drim-base`, private to the target project,
  and listed in the recovery's summary (`baseImages`, in the agent log and
  in an offline run's report). This is expected, not an error, and logged
  at INFO.

The trade-off: a base image costs no space of its own (the clone shares its
data), but it stays until its volume is flattened (`rbd flatten`, by the
cloud's operators) or deleted. Then delete it:

```bash
waldur-drim-agent offline cleanup-bases -c drim-agent.yaml --target <profile>
```

which deletes every `drim-base` image of the target project no volume clones
from any more, and lists those still in use (exit 1 while any is left).

### Gates

The manifest's `spec.gates` lists the gates of every operation (§9.6):

```yaml
spec:
  gates:
    - {id: 3f2a…, operation: recover, position: before-transfer, kind: approval,
       title: Cross-border release, approvalsRequired: 2, timeoutSeconds: 86400}
    - {id: 9c1d…, operation: recover, position: before-level, level: 2, kind: secret,
       title: Unseal the vault, secrets: [vault-unseal], confirmationsRequired: 3}
    - {id: 41aa…, operation: validate, position: before-teardown, kind: manual,
       title: Inspect the clone, timeoutSeconds: 3600}
```

An operation reads only its own gates. The earlier form, `spec.recovery.gates`
without `operation`, is read as `recover` gates when `spec.gates` is absent.
The positions:

| Position | `recover` | `validate` | Stops |
|---|---|---|---|
| `before-transfer` | ✓ | ✓ | before the disks are moved (in a validation, before the tenant is made) |
| `after-restore` | ✓ | ✓ | volumes made, nothing booted |
| `before-level` + `level` (≥ 2) | ✓ | ✓ | before boot level `level` |
| `before-applications` | ✓ | ✓ | between the infrastructure and the applications |
| `before-checks` | ✓ | ✓ | everything booted; in a validation before the in-guest checks |
| `before-handover` | ✓ | — | before the recovery hands over |
| `before-teardown` | — | ✓ | before the validation's tenant is deleted |

A gate of the operation at a position it does not have (or `failback`'s
`before-freeze`, `before-switchover`, `before-decommission`) refuses the
operation before anything is made: `failed`, `precondition-failed`, cause
`unsupported-operation`, the gate in the detail. A malformed gate (no id, a
`before-level` without an integer `level` of 2 or more) is `schema-invalid`.
This agent does not implement `failback`: a `failback` command fails the same
way, `unsupported-operation`.

At each position, each of the operation's gates there, in list order:

1. the agent posts `state-changed` `{state: WAITING_INPUT, instructionsRef:
   manifest:gates/<id>}`; Waldur opens the gate and people approve, confirm
   or complete it there;
2. every `gate_poll_interval` seconds the agent re-reads the command and
   finds the gate in its `gates` section:
   - `cleared`: it posts `state-changed` `{state: RUNNING}` and goes on;
   - `timed-out` (or the operation already ended): Waldur has failed the
     operation with `input-timeout`; the agent stops, posts nothing more,
     and tears down;
   - `parameters.abortRequested`: it tears down and posts `aborted`.

If Waldur shows neither for `timeoutSeconds` plus ten minutes, the agent
fails the operation itself with `input-timeout`. A validation waits the
same way (`validation.gate_poll_interval`), and deletes its tenant on every
way out: cleared, timed out or aborted at a gate. A validation's level
durations leave out the time spent waiting at gates; `cloneSeconds` does not. A secret gate is just
another wait: custodians act on the target and confirm in Waldur; no secret
value passes through the agent or Waldur.

The events of a recovery with an approval gate before the transfer and a
manual step before the hand-over:

```text
accepted
started              stage=restore
progress             stage=verify   artifact=…, step=reading
state-changed        WAITING_INPUT  instructionsRef=manifest:gates/<approval>
state-changed        RUNNING
progress             stage=restore  component, artifact, step=preparing|reading|stored, bytes, items
progress             stage=verify   component=<dependent>, items   (while a startup gate waits)
progress             stage=restore  itemsDone/itemsTotal (servers up)
state-changed        WAITING_INPUT  instructionsRef=manifest:gates/<manual>
state-changed        RUNNING
progress             stage=cleanup  (hand-over)
progress             stage=restore  step=finalizing, itemsDone/itemsTotal = components recovered
completed
```

### Failure and cleanup

A recovery that fails or is aborted before the hand-over deletes what it
made (servers, ports, volumes, images, groups, router, networks, key),
unless the target sets `keep_on_failure: true`. Networks a target maps are
never deleted. A recovery the agent finds interrupted (`RUNNING` or
`WAITING_INPUT` when it starts) is cleaned up the same way, by its markers
in the target project, and reported failed.

### Schema

Packages backed up from a policy with gates carry `spec.gates` (older ones
`spec.recovery`) in their manifest, and each package ships the schema at
`schema_path`. Point `schema_path` at the current DRIM v1beta1 schema, which
defines `spec.gates` (`$defs.gate`): with an older one, `spec` refuses the
extra property and a validation's `manifest-schema` check of such a package
fails.

## Break-glass recovery without Waldur

When Waldur itself is down, the agent can list, verify and recover packages
from the package store alone, with `waldur-drim-agent offline …`. These
commands never contact Waldur (no API client is even made); everything
Waldur supplies online comes from the agent's configuration, the package and
the operator instead.

### Prerequisites, kept outside Waldur

Keep these where they survive a Waldur outage, on the director next to the
agent, say, and test them before you need them:

- the agent's configuration file with the **store credentials**
  (`stores[]`, with `endpoint`), the **recovery target**
  (`recovery.targets.<profile>` with its `project_id`, `probe_image` and
  `probe_flavor`) and `openstack.cloud`;
- `clouds.yaml` for that cloud;
- the **signing key** (`signing_key_path`): an offline recovery's report is
  signed, and without a key it is refused;
- for the trust anchor (below), either the **index SHA-256** of the revisions
  you would recover, or `offline.trusted_report_keys`:

```yaml
offline:
  trusted_report_keys:          # validation reports signed by these vouch for a package
    - SHA256:3b6f…              # waldur-drim-agent -c drim-agent.yaml --print-fingerprint
  log_dir: /var/log/drim-agent  # the local event log and a copy of each report
```

### Commands

```bash
# What the store holds: infosystems, complete revisions, index SHA-256,
# size, disks, and the newest validation's verdict and signature.
waldur-drim-agent offline list -c drim-agent.yaml [--store <uuid|bucket>] [--infosystem <id>]

# Verify a revision without restoring anything: the index, every artifact's
# SHA-256 (disks streamed, raw and compressed), the manifest against the
# configured schema_path. Exit 0 intact and anchored, 1 a mismatch,
# 3 intact but nothing vouches for it.
waldur-drim-agent offline verify -c drim-agent.yaml --infosystem <id> \
    [--revision <rev>|latest] [--index-sha256 <hex>]

# Recover into a configured target.
waldur-drim-agent offline recover -c drim-agent.yaml --infosystem <id> \
    --target <profile> [--revision <rev>|latest] \
    --index-sha256 <hex> \
    --gates interactive|file|skip [--gates-file gates.yaml] [--operator <name>] \
    --yes-waldur-is-unavailable

# Later: the offline recoveries recorded in the store, for Waldur to import.
waldur-drim-agent offline reconcile -c drim-agent.yaml --infosystem <id>
```

`--store` may be left out when one store is configured. `latest` is the
newest **complete** revision: one whose `index.json` exists, never one still
being written. Exit code 2 means refused before anything was made (the
reason is printed); 130 an aborted recovery.

Offline, every disk is verified in full before anything is made, as with
`verify_first` (`--no-verify-first` checks them while they restore instead,
recorded as a warning in the report). A package refused before anything was
made exits 2, like any refusal; a failure once resources exist exits 1.

The recovery is the online one (see Recovery): the same package checks, the
same order, the same teardown on failure or Ctrl-C unless `keep_on_failure`,
the same project and store rules. Only the controller differs: the command
is built from the package's own `manifest.yaml` (its recover gates, from
`spec.gates` or the earlier `spec.recovery.gates`, `spec.profiles` and runbook, as Waldur froze them at backup), checked
against the anchored index before use, and the configured store and target.

### The trust anchor

Online, Waldur's `indexChecksum` says which package is the real one. Offline,
one of these must hold, tried in this order, or nothing is recovered:

1. `--index-sha256 <hex>` equals the SHA-256 of the revision's `index.json`.
   A mismatch is refused outright, never passed on to the next rule.
2. A validation report of that revision (`validations/<run>/report.json`)
   whose Ed25519 signature verifies, whose key's fingerprint is in
   `offline.trusted_report_keys`, and which names the same infosystem,
   revision and index SHA-256. The key is the one pinned in the config,
   never the `.pub` next to the report alone. A verdict other than `passed`
   is recorded as a warning.
3. `--trust-store`: the package is taken as it is in the store. Recorded as
   a warning in the report, since anyone who can write to the store could
   have changed it.

`index.json` lists every artifact's SHA-256, so anchoring it anchors the
whole package: every artifact is checked against it before it is used, and
the disks while they stream.

**Record the index SHA-256 in advance.** Waldur shows it as the package's
**Index SHA-256** (DR tab, packages), and it is `package.indexSha256` in
every validation report (`report.json` in the store, and wherever Waldur
renders or exports the validation history). Keep the latest validated
revision and its index SHA-256 in your runbook or password safe after each
validation, so it is at hand in a disaster; or pin the validation key, so
the store's own signed reports serve.

### Gates offline

The package's recover gates still stop the recovery at their positions,
`before-level` ones included (shown as `before-level <n>`):

- **`interactive`** (default): each gate prints its title, kind, position
  and its runbook section, and asks for names. An approval gate needs that
  many **distinct** approvers, never the operator; a secret gate needs that
  many custodians per secret name, who supply the secret on the target
  themselves (only their names are typed, never a value); a manual step
  needs `DONE` typed and the name of who did it. Ctrl-C or end of input at a
  prompt aborts.
- **`file`**: decisions from a YAML file, checked against every gate before
  anything is made:

  ```yaml
  decisions:
    - {gate: <id>, action: approve, by: alice, at: "2026-11-25T04:00:00Z"}
    - {gate: <id>, action: approve, by: bob}
    - {gate: <id>, action: confirm, secret: vault-unseal, by: carol}
    - {gate: <id>, action: complete, by: dave}
  ```

  Only `gate`, `action`, `by`, `at`, `secret` (a name) and `comment` are
  accepted; a file with anything else, such as a `value`, is refused.
- **`skip`**: no gate stops the run; each is recorded as skipped.

Every offline recovery needs `--yes-waldur-is-unavailable`.

### What it leaves

Events go to the terminal (stage, component, disk, bytes and ETA) and as the
protocol's JSON Lines to `<log_dir>/drim-recovery-<run>.jsonl`. At the end,
whatever the outcome, the run writes into the package's prefix, and a copy
under `<log_dir>/drim-recovery-<run>/`:

- `recoveries/<run>/events.jsonl`: every event, as Waldur would have got it;
- `recoveries/<run>/report.json`: `kind: DRIMOfflineRecoveryReport`, run,
  infosystem, revision, `package.indexSha256`, target, the trust anchor
  used, operator, each gate's decision with who and when, outcome and
  reason, what was recovered, start, finish and duration, and warnings;
- `report.json.sig` and `report.json.pub`: its Ed25519 signature with
  `signing_key_path`, verifiable as a validation report is.

`offline reconcile` lists these, with their signatures checked, as the
summary Waldur would import once it is back.

## Why an operation failed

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

`docs/drim-failure-causes.md` describes each one.

**Finding an incident.** The agent logs every failure at ERROR, with the
full error and its traceback, under the incident reference the event
carries:

```bash
grep -A40 'incident a12c8152-0007' /var/log/drim-agent/agent.log
```

An offline recovery's `report.json` holds the same in `outcome`
(`status`, `reasonCode`, `cause`, `detail`, `incident`).

## Running

```bash
waldur-drim-agent -c drim-agent.yaml          # poll every poll_interval
waldur-drim-agent -c drim-agent.yaml --once   # one poll, then exit
```

### Logs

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
