# Reading disks from Ceph RBD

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
