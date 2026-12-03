# Review gate

**Ruling of 2026-12-03: no AI in the merge path.** The model reviewer, its workflow, prompt
and output schema are removed. The gate is deterministic: every check below gives the same
answer for the same commit, and none of them is a model. Agents still review each other
(`AGENTS.md`, "Review rotation"), but those reviews go to a file and never block a merge.

**Status:** not enabled. `ci.yml` runs only by hand until the owner switches its triggers
on. Rows marked *to build* are written by Antigravity on `ci/deterministic-checks`, as
standard-library scripts under `tools/`, called from `.github/workflows/ci.yml`.

| Tool | Version | Fails on | Dev dependency |
| --- | --- | --- | --- |
| ruff, lint | 0.17.6 | Any finding from the rule sets in `pyproject.toml` (E, F, I, B, UP, S) | Yes, in the lock |
| ruff, format | 0.17.6 | Any file that `ruff format --check` would change | Yes, in the lock |
| pytest | 9.2.0 | A failing test, a collection error, an unregistered marker (`--strict-markers`), or no tests collected once `tests/` exists; run on Python 3.11 to 3.14 | Yes, in the lock |
| coverage.py | 7.18.0 | Coverage under 90% for `src/vigil`, under 95% for `vigil.runstate`, under 100% branch coverage for any module in `vigil.record` (which holds the writer and the disclosure rules), or under 100% branch coverage for any module under `vigil.readers` not exempted by name with a reason | Yes, in the lock |
| mutmut | 3.10.0 | A mutation score under 80%, measured separately for `vigil.record`, for `vigil.runstate`, and for each module under `vigil.readers` | Yes, in the lock, with its dependencies, all hashed |
| pip `--require-hashes` | pip bundled with the pinned `setup-python` | Any package whose hash is not in `requirements-dev.lock`, or any dependency the lock omits | No, part of Python |
| `tools/check_test_names.py`, *to build* | this repository | A public function in `src/` with no test whose name contains the function's name, or without at least one `happy` and one `unhappy` marked test | No, standard library |
| `tools/check_imports.py`, *to build* | this repository | An import that crosses a boundary in `AGENTS.md`: a third-party import in `src/`, a forbidden module, `subprocess` outside `vigil.runstate`, or a package importing one it may not | No, standard library |
| `tools/check_size.py`, *to build* | this repository | More than 400 changed lines outside `tests/` and `requirements-dev.lock` without the owner's size-exception approval on the head commit; more than 800 always | No, standard library |
| `tools/check_pins.py`, *to build* | this repository | Any `uses:` in a workflow or action that is not `owner/repo@<40 hex>` or a local `./path` | No, standard library |
| `tools/check_dependencies.py`, *to build* | this repository | A non-empty `dependencies` list in `pyproject.toml`; a changed `requirements-dev.in` without a regenerated lock; a lock entry without an exact version and a hash | No, standard library |
| `tools/check_no_values.py`, *to build* | this repository | A token-shaped string, a `NAME=value` with a credential-shaped value, an absolute home path, or a local denylist term anywhere in the change (INV-A). Reports file, line and kind, never the text | No, standard library |
| GitHub ruleset on `main` | not a package | A merge without one approving code-owner review given after the last push; a force push or deletion; a required check missing or red; any bypass entry | No |
| GitHub Actions settings | not a package | An action not pinned to a full commit, or not from GitHub or an allowed owner | No |
| `ruleset-drift.jq`, run by hand | jq 1.7.1 | A live ruleset weaker than `.github/review-gate/expected-ruleset.json` | No |

Notes:

- `ci.yml` runs the pull request's own copy of these checks, so a pull request can weaken
  a check it is judged by. The owner is code owner of every path, and `tools/`, `.github/`
  and `AGENTS.md` are listed again in `CODEOWNERS`, so such a change is always in front of
  the owner. That is the price of having no separate workflow that runs the default
  branch's copy.
- The size limit counts documents. An exception is an approving review by the owner, on
  the current head commit, whose text names `review-gate/size-exception` (rule in
  `.github/review-gate/approval.jq`, approvers in `policy.json`).
- No check is switched off, loosened or bypassed to land a change (INV-F). A wrong check
  is changed in its own pull request.
- Emergency: only the owner, with an issue opened first naming the one setting changed,
  restored before any other merge. An emergency without that issue is a bypass.
