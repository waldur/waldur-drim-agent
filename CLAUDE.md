# waldur-drim-agent

The DRIM disaster-recovery service for Waldur infosystems. It polls Waldur's
DR operations (`/api/infosystem-dr-operations/`) as a DR service of the
infosystem's team, executes backups, validations and recoveries against the
cloud (OpenStack, optionally reading disks straight from Ceph RBD), stores
packages in S3, and reports every step back as DRIM §9 events.

It imports nothing from Waldur or the site agent: the contract is the REST
protocol in `waldur_drim_agent/api.py` and the DRIM manifest. The server side
lives in `waldur-mastermind` (`src/waldur_mastermind/infosystem/drim/`); keep
the two in step when an event or command field changes.

- Python floor is 3.9: no `match`, and pydantic models keep `Optional[...]`.
- Check before pushing: `uv run ruff check . && uv run ruff format --check . && uv run pytest`.
- Commit format: `Description [waldur/waldur-mastermind#1323]` (the issue
  lives in mastermind).
- Release: push a tag such as `0.2.0`; CI publishes it to PyPI.
