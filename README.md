# Vigil

Status: the specification is published: the record format (`docs/record-format.md`),
the invariants (`docs/invariants.md`) and the claims it rests on (`docs/claims.md`). The
scanner is in development; code arrives one reviewed pull request at a time. The review
gate (`docs/review-gate.md`) is designed and not yet enabled.

## What Vigil is

Vigil is an open, read-only scanner for AI agents on developer machines. It runs through
the endpoint tooling a company already has and leaves nothing running. For every agent
it reports what the agent may do without asking, which credentials are within reach and
which it used, what it is connected to, what it exposes to the network, and what it did.
Every answer is labelled by how strong it is, and "unknown" is never written as "none".

Three deliverables:

1. **The scan.** One command. It runs once, writes one record file for the machine, and
   exits.
2. **The machine report.** That record as a readable page, opened as a file.
3. **The fleet report.** One command turns a folder of record files into a single page
   for a security leader. No server, no database.

## What Vigil is not

- Not an always-on collector or daemon. Nothing stays running after a scan.
- Not a proxy. It does not sit in the path of network traffic.
- Not prompt capture. It never reads, stores or shows prompt text or model output.
- Not a dashboard or a server.
- Not a tool that changes the machine. It reads; it writes only its own record file.
- It does not report itself.

## Rules it is built under

- `docs/product-definition.md`: the governing definition.
- `docs/invariants.md`: six invariants, INV-A to INV-F. The first is that no credential
  value is ever read, stored, logged or shown.
- `docs/review-gate.md` and `CONTRIBUTING.md`: every change will pass a deterministic
  review gate before it merges. The gate is designed and not yet enabled.
- `AGENTS.md`: how the AI agents that write most of the code work here.

## Requirements

Python 3.11 or newer. The scan uses the Python standard
library only. macOS is the only platform in the first release.

## Licence

Apache License 2.0. See `LICENSE`.
