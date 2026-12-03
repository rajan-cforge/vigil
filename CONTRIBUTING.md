# Contributing

Every change to this repository merges through a pull request that passes the review
gate. The gate is designed in `docs/review-gate.md`; that note is the authority, and
this page is the short form. The gate's workflows are in `.github/workflows/` and are
not yet active: the owner switches them on when the repository and its settings exist.

## The gate, in short

1. **Who opens pull requests.** Work written by an AI agent is opened by a machine
   account, never by the owner's account, so that the owner's approval is a second
   pair of eyes and not self-approval.
2. **Owner approval.** Every pull request needs the owner's approving review. The
   owner is the code owner for every path (`CODEOWNERS`).
3. **Size.** At most 400 changed lines outside tests; documents count. An exception
   needs approval from someone who is not the author, and no exception goes above 800.
4. **No AI in the merge path.** Every required check is deterministic. Agents review
   each other's branches, but those reviews are written to a file and never block.
5. **Dependencies.** The scan has no runtime dependencies. Development tools are
   installed from a lock file with hashes. A change to `pyproject.toml`, the lock file
   or a workflow is checked and called out for the owner.
6. **Actions.** Every GitHub Action is pinned to a commit.
7. **No bypass.** Nobody is on a bypass list. The emergency procedure in
   `docs/review-gate.md` says what happens when something must be fixed at once.

## Before you open a pull request

- Tests first. A test that fails for the right reason comes before the code. Agents
  follow `AGENTS.md`.
- Read `docs/invariants.md`. A change that touches what is read from a machine or
  written to a record says, in its description, how each invariant still holds.
- Never put a real credential, token, prompt, command line or permission rule in a
  test, a fixture, a commit message or a pull request. Fixtures use the shapes seen on
  real machines with invented values.
- No machine-specific names: no user names, host names, project or folder names.
- Standard library only in `src/`. A new development tool is a dependency change and
  needs the owner's approval first.
- One subject per pull request. If it does not fit in 400 lines outside tests, split it.

## What the implementer does not do

Push to the default branch, merge their own pull request, change repository settings,
or approve an exception to the size limit on their own work.
