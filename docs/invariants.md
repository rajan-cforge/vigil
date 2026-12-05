# Invariants INV-A to INV-F

Six rules that hold for every change. A pull request that touches what Vigil reads,
writes or shows says in its description how each one still holds.

The invariants come from the brief under which Vigil was first built; the owner confirmed
this wording for this repository on 2026-12-03.

## INV-A. No credential value leaves the parser

Vigil never stores, logs, displays or transmits a credential value. It may parse a file in
memory with an ordinary parser; what leaves a reader is only what this section allows (owner,
2026-12-04, replacing "never reads"; the zero-buffer scanners already built stay).

- Names, kinds, counts, key names, paths and protection states only.
- The same holds for prompt text, model output, command output and file contents.
- Command lines and permission-rule text are treated as carrying credentials, because
  on real machines they do. They are never stored or shown; a reduced shape (the tool
  and the program name) is the most that is kept.
- Safety never rests on masking. If text would need masking to be safe, it is not kept.
- Error messages, logs and tracebacks never include file content.
- Agents working on Vigil never read a real credential value into their own session, and
  never print one: their sessions are sent to their vendors.

## INV-B. The reports cannot execute data

No `innerHTML`, no `eval`, no inline event handlers; text enters a page through
`textContent` only. Every string that came from a machine or from a record file is
hostile text. The machine report and the fleet report place it as text and never as
markup, a path, a key or a selector. The fleet report validates every record it reads.

## INV-C. Tri-state everywhere

Every answer is yes, no or unknown, and unknown carries its reason. Unknown is not none.
Nothing that was not looked at is written as "no", zero or an empty list, and no cell in
a report is blank.

## INV-D. Attribution is honest

Vigil says a thing belongs to an agent only on evidence it can name, and every answer
carries a strength (verified, exact, likely, unknown) and its basis. A guess presented as
a fact is a defect. What could not be tied to an agent is counted as unattributed, not
assigned to the nearest one.

## INV-E. Vigil does not report itself

Vigil's own process, files and any component it ships are never listed as an agent, an
AI-enabled app or a finding.

## INV-F. The gate stays green

Every check in the review gate passes on every merge. A check is never switched off,
loosened or bypassed to land a change; if a check is wrong, it is changed in its own pull
request, reviewed like any other.
