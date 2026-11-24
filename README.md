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
   - per snapshot, a temporary volume, Cinder's upload-to-image (raw), and
     the image streamed through sha256 and gzip into a multipart upload;
   - the manifest, representation information, `index.json` and a BagIt
     checksum list.
4. Every step is reported as an event (`accepted`, `started`, `progress`,
   `package-stored`, `completed`, or `failed`/`aborted`). Waldur registers
   the package from the `package-stored` event.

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

Waldur never hands out store credentials, so they live here. The OpenStack
credentials come from `clouds.yaml` and must be able to snapshot the
infosystem's volumes and, for `quiesced`, stop and start its servers.

## Running

```bash
waldur_site_drim_agent -c drim-agent.yaml          # poll every poll_interval
waldur_site_drim_agent -c drim-agent.yaml --once   # one poll, then exit
```
