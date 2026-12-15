# AGENTS.md

The one rule file for every agent working here. Since 2026-12-12 all agents are Claude Code
sessions in two roles, builder and reviewer (owner, 2026-12-12).
`CLAUDE.md` only points here. If this file and another document disagree, this file wins
for how agents work, and `docs/record-format.md` wins for what the record holds. The owner
changes this file; agents propose changes in their report.

## The product

1. Vigil is an open, read-only scanner for AI agents on developer machines (macOS first).
2. One command runs once, writes one record file for the machine, and exits; nothing stays running.
3. For each agent it reports what it may do unasked, credentials in reach and used, connections, network exposure, and activity.
4. Every answer is labelled by strength and basis; unknown is never written as none.
5. A static machine report and a static fleet report read the records; no server, no database.

Full text: `docs/product-definition.md`. Record: `docs/record-format.md`. Claims: `docs/claims.md`.

## Invariants (full text: `docs/invariants.md`)

- **INV-A. No credential value leaves the parser** (owner, 2026-12-04). The product may parse
  files in memory with ordinary parsers. No credential value is stored, logged, displayed,
  written to the record or report, or put in an error message or traceback: only names,
  kinds, counts, paths and protection states leave a reader. Command lines and
  permission-rule text count as credential-bearing: only their reduced shape leaves. Masking
  is not a safeguard. For agents working on Vigil the old rule stands: never read a real
  credential value into your own session, because your session goes to your vendor. Inspect
  real files only with scripts that report file, line, variable name, kind and counts.
  Fixtures use the shapes seen in evidence with invented values, never real ones.
- **INV-B. The reports cannot execute data.** Text from a machine or a record is placed as
  text only: no `innerHTML`, no `eval`, no inline handlers.
- **INV-C. Tri-state everywhere.** Yes, no or unknown, and unknown carries its reason.
  Nothing not looked at is written as no, zero or an empty list.
- **INV-D. Attribution is honest.** Every answer carries a strength and a basis; what
  cannot be tied to an agent is counted as unattributed.
- **INV-E. Vigil does not report itself.**
- **INV-F. The gate stays green.** No check is switched off, loosened or bypassed. A wrong
  check is fixed in its own pull request.

## Package layout and import boundaries

```
src/vigil/
  registry/    known agents, apps and components: data and value types
  record/      vocabularies, line validator, file reader, writer, disclosure rules
  scan/        write_scan: runs the readers and hands findings to the writer
  runstate/    process and launchd snapshot; which known agents are running
  discovery/   which registry entries are installed, and where
  readers/     one module per reader; each returns answers for one part of a record
  report/      the machine report and the fleet report: static pages built from record files
tools/         CI checks (standard library scripts)
tests/<package>/   mirrors src/vigil/<package>/
```

- `src/` may import only the standard-library modules on the allowlist in
  `tools/check_imports.py`. The list lives there, in one place. No `eval` or `exec`
  anywhere in `src/`.
- `vigil.registry` imports nothing from `vigil`.
- `vigil.record` imports nothing from `vigil`. It keeps the writer, the line validator and
  the file reader; the writer takes findings plus the machine mapping and never reads the
  machine. The registry and the clock reach the writer through the machine mapping
  (rulings of 2026-12-03).
- `vigil.scan` owns `write_scan` and may import any `vigil` package. Nothing imports
  `vigil.scan`.
- `vigil.report` imports `vigil.record` only (to read record files). It runs no program, reads
  no environment or arguments, and the pages it writes make no network request; record
  values are inserted as text only (INV-B).
- `vigil.runstate` imports `vigil.registry` only. It is the one package allowed
  `subprocess`: argument lists, a timeout on every call, never `shell=True`.
- `vigil.discovery` imports `vigil.registry` only. It reads file names, bundle and
  launchd property lists and version metadata; never a settings file's contents.
- `vigil.readers` imports `vigil.registry` and `vigil.record.vocab` only. A reader takes
  the discovered agent and the paths to read, and returns a mapping from record field path
  (for example `permissions.agent.rule_sets`) to an answer object in the record format's
  shape. It never returns or logs a rule's text, a name the disclosure rules hold back, or
  a credential value (INV-A).
- Neither `vigil.discovery` nor `vigil.readers` runs programs or reads process arguments
  or environments.
- `src/` never imports `tools/` or `tests/`; `tools/` never imports `src/` (it reads files
  as text or syntax trees).
- In every Python file, the first statement after the module docstring is
  `from __future__ import annotations`. Public functions have type hints and a one-line
  docstring. Invariants in code use `if ...: raise`, not `assert`.

## Roles and ownership

| Role | Who | Owns or does |
| --- | --- | --- |
| Builder | A Claude Code session on the owner's Mac (with Remote Control), so it can run real scans and observation scripts | All code and tests under `src/`, `tests/`, `tools/` and `.github/workflows/`; opens one pull request per change and stops |
| Reviewer | A separate Claude Code session with its own context, which never wrote the code under review | Reviews every pull request on GitHub at its head commit; merges it pinned to that commit when there is no open P1 or P2 and CI is green |
| Owner | Rajan | `AGENTS.md`, `CLAUDE.md`, `docs/`, `pyproject.toml`, `requirements-dev.*`, `CODEOWNERS`, `.github/review-gate/`, and every ruling |

The builder never reviews or merges its own work. The reviewer does not edit a builder's
branch; it may open pull requests for owner-owned files when the owner asks. Such a pull
request merges on the owner's approval, recorded on the pull request, with no builder review
(owner, 2026-12-15). A needed change to an owner-owned file goes in the report as a request.

### Shared helpers

- Before writing a helper, search `src/vigil` for one that already does the job, and import
  it where the import boundaries allow. Ownership limits who edits a file, not who imports it.
- Helpers used by more than one reader live in `src/vigil/readers/_common.py`. Helpers that
  `record` and `report` share live in `src/vigil/record/`.
- If the helper you need must move or change, move it into the shared module in the same pull
  request. Do not copy it.
- A copied function is a review finding. The one intended copy is the secret test in
  `src/vigil/record/identifiers.py`: the validator must not trust the reader.

## Tests

- Tests first. A test that fails for the stated reason is committed before the code, and
  the tests and the code that makes them pass land in the same pull request; the branch
  shows the tests committed first. No `xfail`, no `skip`.
- Every public function has a test whose name contains the function's name.
- Every public function has at least one test marked `@pytest.mark.happy` and one marked
  `@pytest.mark.unhappy` (markers registered in `pyproject.toml`; unknown markers fail).
- Coverage, measured by coverage.py with branch coverage on (owner's decision, 2026-12-03):
  - at least 90% for `src/vigil` as a whole;
  - at least 95% for `vigil.runstate`;
  - 100% branch coverage for every module in `vigil.record`, which holds the writer and
    the disclosure rules (what leaves the machine and under which name);
  - 100% branch coverage for every module under `vigil.readers`, unless it is exempted by
    name with a reason.
- Mutation testing with mutmut. Mutation score at least 80%, applied separately to
  `vigil.record`, to `vigil.runstate`, and to each module under `vigil.readers`. Agents do
  not run it per branch (owner, 2026-12-04). The reviewer runs it after each merge batch; a
  module below 80% gets a follow-up branch from its owner, and every module meets 80%
  before the second release. It is not a condition of the first release (owner, 2026-12-15).
- Tests never touch the real home directory, real settings, real processes' command lines
  or the network. Machine state comes in as fixtures.
- Report pass and fail counts as your own run, and say whether anyone reran them.

## Before you mark a branch ready

Vigil's first release answers the headline questions for each agent at the right level: whether it
can run any shell command, read or write the home folder or a credential folder, or run in bypass
mode, and which credentials are in reach. Every branch that adds or changes code in
`vigil.discovery`, `vigil.readers`, `vigil.runstate` or `vigil.record` passes these three checks,
each shown by tests. The pull request description lists those tests under the number of the
check they cover.

1. **Bad input never raises.** An unreadable, malformed, oversized or deeply nested file, and a
   value of the wrong type anywhere in it (number, boolean, string, list, map, null), gives
   `unknown` with reason `unreadable` for what it feeds, or a reported problem in the validator.
   It never raises and never stops the rest of the scan. A file that does not exist is absence,
   answered as the record format says for that field, not an error.
2. **Every gap is recorded.** Every location that was not read, was skipped, could not be read,
   or lies beyond a limit shows in `coverage` and `missing`, or in an `unknown` with its reason.
   An answer is `no`, `none` or `complete` only when nothing that could change it was skipped.
3. **Nothing read from the machine is repeated.** No answer, problem message, log line or
   exception text contains a path, file name, key, name or value read from the machine, unless the
   record format allows that field and the disclosure setting turns it on.

Review depth follows risk (owner, 2026-12-04). Code that opens files, transcripts or process
data, or decides what leaves the machine (`vigil.readers`, `vigil.discovery`, `vigil.runstate`,
`vigil.record`), is read line by line for INV-A. Everything else passes on green CI and on correct
headline answers in the latest record from the owner's Mac.

A review finding is P1 or P2 only when the branch breaks one of these three checks, or gets a
headline answer wrong: a wider permission reported as narrower, a credential in reach left out, or
a mode misread. Everything else, such as which group a narrow rule falls in or a rule-set count
that does not change a headline answer, is a note: it never sends a branch back and is fixed only
when it is cheap. Group counts in `permissions.agent.rule_sets[].groups` are best effort.

## Pull requests and branches

- At most 800 changed lines outside `tests/` and the lock file; documents count. Size
  exceptions are not supported yet: a change over 800 lines outside tests is split. Do not
  stack branches when one branch fits.
- One worktree per builder session, under `~/Projects/vigil-wt/<name>`, on its own branch.
  Work only there.
- When a branch is ready for review, its author pushes that branch and opens a pull request
  against `main` (owner, 2026-12-04). CI runs on it.
- The builder does not wait for the owner to relay reviews (owner, 2026-12-15). While it has
  an open pull request or waits on another's merge, it checks GitHub every 10 minutes for a
  new review verdict, a merge or a failed check, and acts on what it finds. The builder never merges, pushes to
  `main` or force-pushes a reviewed commit. A fix after review is a new commit on the same
  branch. No agent changes git configuration, repository settings, rulesets, secrets or
  variables.
- The reviewer merges a pull request only when its latest review gives the verdict
  `APPROVED at <commit>` for the current head commit, CI is green, and the merge is pinned to
  that commit (owner, 2026-12-12). While the builder and the reviewer share the owner's GitHub
  account, GitHub refuses an approval from the pull request's author, so the verdict is the
  first line of a comment review.
- The deterministic gate (`docs/review-gate.md`) still has the last word once it is enforced.
  Its approval rule counts only an approval from an account other than the author, so before
  it is switched on the builder works from an account of its own and the reviewer approves as
  the owner. Until then, a change to dependencies or gate files is merged by the owner, not the
  reviewer.
- Run `git branch --show-current` before every commit. Commits carry no AI attribution
  trailers.
- Code ported from the earlier repository is read line by line, cut to what the scan
  needs, and reviewed as new code. Sources are in `docs/migration-plan.md`.

## Secrets and permissions

- Never put a secret on a command line, in an environment assignment before a command, in
  a file you write, or in a commit message.
- No broad allow rules in any agent's settings: no bare tool names, no wildcards over a
  shell, interpreter or package runner. Never run in a bypass mode.
- A denied action is not retried in another form. Report it.
- Never disguise code to get past a check. Exempt it openly, with a comment and a reason.

## Reviews

The reviewer reads the pull request at its head commit, line by line where the rules above
require it, and posts the result as a GitHub review on the pull request. Its first line is
`Reviewer verdict: APPROVED at <commit>` or `Reviewer verdict: CHANGES NEEDED at <commit>`,
and each finding is marked P1, P2 or note. The builder answers each point in its next commit
or report.

The repository is public. A review, a pull request, a commit or an issue never quotes anything
read from a real machine: no real paths, project names, credential names or identifiers, scan
output or observed versions. Cite fixtures with invented values instead.

## Private notes

Observations from the owner's Mac, real scan records, listings and draft patches live in the
private repository `rajan-cforge/vigil-notes`. The board that ran until 2026-12-12 is retired;
open pull requests and their reviews are the status.

## Reports

At most ten lines. Lead with the result and the commit. Say what is not done and what
needs the owner. Never quote rule text, command lines or values.
