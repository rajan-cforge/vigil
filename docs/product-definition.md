# Vigil: product definition

Vigil is an open, read-only scanner for AI agents on developer machines. It runs through
the endpoint tooling a company already has and leaves nothing running. For every agent it
reports what the agent may do without asking, which credentials are within reach and
which it used, what it is connected to, what it exposes to the network, and what it did,
each answer labelled by strength. It writes a standard record for an existing SIEM, and
it produces an assessment that tells a security leader, across a fleet, whether AI agents
are a real exposure and where.

## Three deliverables

a. **The scan.** One command, runs once, exits. One record file per machine.
b. **The machine report.** That record as a readable page, opened as a file.
c. **The fleet report.** One command turns a folder of record files into a single HTML
   page for a security leader. No server, no database.

## Not the product

An always-on collector, a proxy, prompt capture, and a dashboard. None of them is part of
Vigil.

## How it is built

- Each reader is a scan module: it reads, returns findings, and writes nothing. Readers
  read agent transcripts from disk directly. There is no database.
- The scan uses the Python standard library only, so that it can later be built into one
  signed program.
- The record format (`docs/record-format.md`) comes first. One record per agent per
  machine, versioned. It decides what leaves the machine: by default, machine identity (host, user, serial),
  facts, counts, rule groups and shapes, modes, credential kinds, profile and variable
  names, account names, tool-server names, project paths, exposure and evidence. Never, at
  any setting: credential and environment values, command lines, rule text, prompt and
  transcript text, file contents (owner, 2026-12-04). It states how a company turns items
  off, and where the record follows the OCSF AI agent object and where it cannot.
- The machine report and the fleet report are static pages built from records.
- How Jamf, Falcon and Intune each run a script on a schedule and return a file, and how a
  management profile grants Full Disk Access to one signed program, is researched from
  vendor documentation read directly and recorded in `docs/claims.md`, before any code
  depends on it.

## Order

1. The record format.
2. The tool-server process join.
3. Credentials in reach and credentials used.
4. The machine report.
5. The fleet report.
6. Freshness and completeness.
7. Rule groups and the effective permission mode.
8. The remaining readers.

## Rules

Tests first; invariants INV-A to INV-F (`docs/invariants.md`); no push without review; no
merge by the implementer; never print prompt text or credential values. How agents work
here: `AGENTS.md`.
