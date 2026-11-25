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

## Running

```bash
waldur_site_drim_agent -c drim-agent.yaml          # poll every poll_interval
waldur_site_drim_agent -c drim-agent.yaml --once   # one poll, then exit
```
