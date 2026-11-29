# Validation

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
   - the manifest against the DRIM schema at `schema_path` (by default the copy bundled with the agent)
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
   `before-applications` gates as a recovery does (see [Recovery → Gates](recovery.md#gates)),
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
stop the run as they stop a recovery (see [Recovery → Gates](recovery.md#gates)):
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

## Signed evidence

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
