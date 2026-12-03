# Migration plan

What is carried over from the earlier repository, from where exactly, and in what order.

Rules for every step:

- Each pull request is at most 400 changed lines outside `tests/` and the lock file;
  documents count. An exception, approved by the owner, can go to 800 and never beyond.
- Nothing is copied wholesale except the two approved documents (Phase 0). Code is ported:
  read line by line, cut to what the scan needs, and reviewed as new code. Anything that
  depends on the old database, proxy, collector or dashboard is left behind.
- Standard library only. Tests come in the same pull request as the code, written first.
- Owners, layout and test rules: `AGENTS.md`.

## Sources

The earlier repository is `ai-runtime-monitor-enterprise`, local clone at
`~/Projects/ai-runtime-monitor-enterprise`. It is frozen. Each item is taken from the
commit named, not from a branch head.

| Item | Path in the earlier repository | Branch | Commit |
| --- | --- | --- | --- |
| Record format (copied in Phase 0) | `docs/design/record-format.md` | `research/agent-ground-truth` | `4efb1c65e1ad200f9047b7f5b9e2ab176bda8b38` |
| Claims (copied in Phase 0) | `docs/research/claims.md` (last changed in `74f88f8`) | `research/agent-ground-truth` | `4efb1c65e1ad200f9047b7f5b9e2ab176bda8b38` |
| Registry data | `src/claude_monitoring/agents/registry.py` (815 lines), `src/claude_monitoring/agents/model.py` (104), `tests/agents/test_registry_tiers.py` | `feat/registry-tiers` | `0d271ae944d0a965c72b2356a493bdcedce8b984` |
| Run-state | `src/claude_monitoring/agents/runstate.py` (435 lines), `tests/agents/test_runstate.py` (541); both last changed in `7250a7b` | `feat/registry-tiers` | `0d271ae944d0a965c72b2356a493bdcedce8b984` |
| Track B record tests | `tests/record/` (26 files, about 5,200 lines added) | `test/record-format` | `3a603eb25cdc08adad39513c6a77e70f39bc628b` |

Differences between a source and its copy here:

- `docs/record-format.md`: the status paragraph near the top, and eight lines in the
  introduction, the verification plan and the "Round trip" section, reworded so that they
  no longer refer to the earlier plan's stages, the private inventory of the test machine
  or the earlier product. No field, vocabulary, rule or example changed.
- `docs/claims.md`: every sentence that described the machine the evidence was gathered
  on was removed or reworded (74, by the editing script's count: installed versions,
  profile counts, certificate names, products present, consent notes, evidence file names
  and both mentions of the owner by name). Every vendor claim, verdict and source is kept.
  Eight verdicts that rested only on an observation now say "observed on one test machine;
  not reproduced here". Rows M2 and M3, which concerned the earlier product's database,
  are withdrawn; their ids are kept so that citations do not shift.

## Machine-detail check (2026-12-03)

Run by script before and after the edits, printing categories, counts and line numbers
only. In both documents, as copied: no local denylist term; no host name, user name,
hardware UUID, serial number, email address, process id, MAC address or this machine's
macOS build; no absolute home path. Home-relative paths are vendor locations
(`~/.claude`, `~/.codex`, `~/Library` and the like). IP-shaped values are certificate
OIDs and loopback addresses. UUID-shaped values are the record format's invented test
vector and one invented example scan id. Three phrases in the record format still speak
of "this machine"; each means the machine being scanned.

## Track B choices: the reviewer's rulings (2026-12-03)

- The registry and the clock are passed to the writer through the machine mapping:
  **accepted**.
- A known marketplace is matched by its name **and** its recorded source, never by name
  alone.
- Plugin file layout: fixtures come from the shapes seen in the evidence. Where vendor
  documentation differs, the evidence wins and the difference becomes a claims row.
- Plugins: **installed** and **enabled** are two separate counts.

Tests on `test/record-format` that do not follow the second, third and fourth rulings are
changed when they are ported (step 5a), before any writer code.

## Phase 0. The skeleton and the two documents

Commits on `main` before the gate exists, not pull requests. The AI review gate is
removed (ruling of 2026-12-03: no AI in the merge path); the deterministic gate is in
`docs/review-gate.md`. `AGENTS.md`, the record format and the claims are added.

## Step 1. Registry data (Claude, `feat/registry`)

Known agents and AI-enabled apps: identifiers, tiers, the claims each tier rests on,
flags, Team IDs with their source or "publisher not confirmed", anchors, and each entry's
registry feature keys.

| PR | Content | Counted lines (estimate) |
| --- | --- | --- |
| 1a | Value types (`Tri`, `TriValue`, `Agent`, `Component`), the entry type, the vocabularies, and the table of agents that discovery will read | about 390 |
| 1b | Entries known but not yet discovered, the component table, the combined registry, the feature-key lists with a test that every key is in the record format | about 130 |

Left behind: the old `BROWSER_AI_PATTERNS` host map and anything that reads the database.
Module path: `vigil.registry`.

## Step 2. Run-state (Codex, `feat/run-state`)

Which known agents are running, from one process snapshot.

| PR | Content | Counted lines (estimate) |
| --- | --- | --- |
| 2a | The process and launchd snapshot, the types, the path helpers (the source file's first 255 lines) | about 255 |
| 2b | Matching, the unclassified count, `compute_run_states` | about 180 |

Port notes: the old module found Vigil's own processes from the collector's pid files.
There is no collector; INV-E becomes "this process and its descendants", rewritten, not
ported. Every `subprocess` call is an argument list with a timeout. Module path
`vigil.runstate`; it imports `vigil.registry`, so 2b follows 1a.

## Step 3. Deterministic checks (Antigravity, `ci/deterministic-checks`)

The rows marked *to build* in `docs/review-gate.md`, as standard-library scripts under
`tools/` with tests, wired into `.github/workflows/ci.yml`. coverage.py and mutmut are
already in the lock. Nothing is carried over: the earlier repository's CI scripts and baselines stay there.

## Step 4. Discovery

The function part of the old `registry.py` (about 300 lines), minus `_add_asset_components`
and `_web_agents`, which read the old database. One pull request if it measures under 400.
Owner to be assigned.

## Step 5. The record: tests, then the writer (Claude)

| PR | Content |
| --- | --- |
| 5a | Track B's tests, ported: module `claude_monitoring.record` becomes `vigil.record`; the document path in `tests/record/spec.py` (`docs/design/record-format.md`) becomes `docs/record-format.md`; the rulings above applied. Failing for the stated reason |
| 5b | Vocabularies and the line validator |
| 5c | The file reader with its limits |
| 5d | The writer: identifiers, file naming, atomic write, disclosure list |

No estimate for 5b to 5d: that code does not exist yet. Each open writer decision in the
record format is ruled before the pull request that needs it.

## Step 6 onward. Readers, in the ruled order

One scan module per reader: tool-server process join; credentials in reach and used; the
machine report; the fleet report; freshness and completeness; rule groups and effective
mode; the rest. Readers on the earlier repository's unmerged branches are reference only:
the settings reader there keeps masked rule text, which the record format forbids.

## Not carried over

The collector, proxy, prompt capture, dashboard, database and their tests; the evidence
scripts; the test machine's inventory and anything else that names a real machine; the earlier CI
scripts and baselines; the earlier gate branch.
