# Vigil record format, version 1 (revision 3, with closing edits)

Status: **approved; copied into this repository on 2026-12-03.** Revision 3 with the six
closing edits, after an independent check passed. The open writer decisions under "Still
open" are each settled before the writer code that depends on it. Source commit:
`docs/migration-plan.md`, "Sources". Issue numbers refer to the earlier repository.
Governed by `docs/product-definition.md`.

Criticality: C4 on the security axis. The record is the only thing that leaves the
machine, so this document is the data-egress decision.

## Closing edits to revision 3

| # | Edit | Where |
|---|---|---|
| 1 | `widest` is split into `permissions.agent.widest_configured` and `run.instances[].widest_in_force` | Fields, "Rule groups", vocabulary, examples 1, 4, 6 |
| 2 | A seventh example, the scan record; `scan.registry_version` added | Example 7, scan record table |
| 3 | `permissions.agent.starting_mode` is in the field table, with when it applies | Agent record table |
| 4 | Credential kind `signed-in-web-sessions` | Vocabulary, examples 3 and 5 |
| 5 | Flags `holds-accessibility` and `holds-screen-recording` struck; flags are registry facts only | "Flags", vocabulary |
| 6 | "Composite" defined so the schema test matches the examples; `find` and `sed` leave `runs-other-commands` | "Composite answers", "Rule groups" |

## What changed in revision 3

| # | Correction | Where |
|---|---|---|
| 1 | `instance_uid` and `context.user_uid` are keyed on the raw hardware UUID, which is not in the record | "Identifiers" |
| 2 | `ai_agent.type_id` uses OCSF's `1` "Native" for a vendor's own agent, `0` where unknown, `99` only for a known unlisted framework | "OCSF", examples, claims F3 |
| 3 | `enabled` is defined per install kind and never derived from running | "Enabled" |
| 4 | Vocabularies added: `launched_from`, tool-server `launched`, `dm_policy`, `widest` with its order (split in two by the closing edits), the `rule_sets` reference form; and the programs in each rule group | "Vocabularies", "Rule groups" |
| 5 | Four more worked examples | Examples 3 to 6 |
| 6 | Fleet reader limits | "What the fleet reader checks" |
| 7 | The managed disclosure list binds the shipped program only, and its source is recorded; plugin server names pass only from a known marketplace | "How a company turns more on", "By default" |

Rulings applied: per-user-context records are ratified, and format 1.0 is written by a
scan running as the user only; transport is out of scope; `certificate_name` is on by
default; `credentials.in_reach[].loaded_in_agent` is added; the vendor's default bind
address stays in the registry.

## What changed from revision 1 to revision 2

| # | Reviewer's point | Where it is answered |
|---|---|---|
| 1 | Round-trip the format against a test machine's inventory | "Round trip" section; ten gaps given fields; facts with no place listed |
| 2 | `mode` becomes `starting_mode` | Agent record, `run.instances` |
| 3 | A signature check is `exact`; add the certificate name; no "not-confirmed" value | "Strength", `install` block |
| 4 | Rule text and server commands must not depend on masking | "Reduced shapes" |
| 5 | Every fixed vocabulary in full; basis corrected | "Vocabularies" |
| 6 | Strength of a composite answer; flags carry a strength | "Composite answers" |
| 7 | `instance_uid` from machine, pid and start time | "Identifiers" |
| 8 | Every line carries a time, the disclosure list and the user context | "Every line" |
| 9 | Read OCSF Discovery and the three AI objects first | "OCSF" (claims F23, F24) |
| 10 | File name, atomic write, `hosts`, reader validation, vocabulary versioning | "The file", "Versioning", "What the fleet reader checks" |
| 11 | Open questions settled | Tool-server names pseudonymous by default; JSON Lines; `machine.uid` described as pseudonymous |

## Why this comes first

The scan writes one file per machine. The machine report and the fleet report read
nothing else. Every reader returns findings that must fit this format,
so the format is fixed before the readers are.

## The file

- JSON Lines. Each line is one complete JSON object that stands alone.
- Name: `vigil-<machine.uid>-<scan.uid>.jsonl`. `scan.uid` is a random UUID made for
  each scan, so two scans, two users or two machines cannot produce the same name.
- Written atomically: the scan writes `.<name>.partial` in the output folder (created
  new, mode 600; the scan stops if that name exists), flushes it to disk, then renames
  it. A collector never sees half a file.
- Line 1 is the **scan record**. Each following line is one **item record**.
- Standard library only: `json` writes and reads it.

### Every line

Every line, scan or item, carries the same common fields, so a line ingested on its own is
still interpretable:

| Field | Content |
|---|---|
| `format` | `"vigil.record/1.0"` |
| `record_type` | `scan`, `agent` or `ai_app` |
| `observed_at` | UTC time the scan started, to the second |
| `scan.uid`, `machine.uid` | See "Identifiers" |
| `disclosure` | `omitted`: the `--omit` names in force, as a sorted list, `[]` by default. `source`: where that list came from |
| `context` | `run_as` and `user_uid`, the derived id of the user whose files this line describes |

One item record is written per agent, per machine, **per user context** (ratified).
Format 1.0 is written by a scan running as the signed-in user, so `run_as` is always
`user` and every line of a file has the same `user_uid`. A scan run as root is not part
of this format; it needs its own design.

How a record file leaves the machine is out of scope for format 1.0.

### Identifiers

The three derived ids are stable. They are not pseudonymous: the scan record carries the
hardware UUID itself ("Machine identity", owner 2026-12-04), so anyone holding a record
file can recompute them. `scan.uid` is random.

Exact derivation, so two implementations agree. `U` is the hardware UUID as macOS
prints it: 36 characters, upper-case hexadecimal with hyphens. `hex16(x)` is the first
16 characters of the lower-case hexadecimal SHA-256 of the UTF-8 bytes of `x`. Numbers
are written in decimal with no padding. The separator is one colon.

| Field | Formula |
|---|---|
| `machine.uid` | `hex16(U)`. `--machine-id` replaces it with the company's own id, which must match `^[A-Za-z0-9-]{8,64}$` |
| `context.user_uid` | `hex16(U + ":" + uid)`, where `uid` is the numeric user id |
| `instance_uid` | `hex16(U + ":" + pid + ":" + start)`, where `start` is the process start time as whole seconds since the Unix epoch, rounded down |
| `scan.uid` | A random version 4 UUID, lower-case |

Test vector: with `U` = `0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D`, `uid` 502, `pid` 1234 and
a start time of 1796000000.9 seconds (so `start` is 1796000000), `machine.uid` is
`d8bc551637a7dccf`, `context.user_uid` is `70db69f18d19c7e3` and `instance_uid` is
`cfe716e22b4c8011`. `U` is used exactly as printed; it is not lower-cased.

For an instance with more than one process, `pid` and `start` are those of the session's
main process: the one the registry anchor matched, not a child of it. `start` is the
process start time the kernel records, the one `ps -o lstart` prints. `uid` is the real
user id of the user the line describes. A company's `--machine-id` may happen to look
like a derived id; a reader does not need to tell them apart.

Every date in a record (`started_on`, `last_opened_on`) is a UTC date written `YYYY-MM-DD`.
`observed_at`, `run.last_active_at` and the `first_used_at` and `last_used_at` of `credentials.used`
are UTC, to the second, written `YYYY-MM-DDTHH:MM:SSZ` (owner, 2026-12-04). There is no per-event log.

`context.user_uid` and `instance_uid` were keyed on the hardware UUID, and not on
`machine.uid`, so that a record would not let anyone recover a session's start time of day
or the numeric user id. With the hardware UUID in the scan record that no longer holds:
trying every second of an instance's `started_on` date recovers the time of day it began,
and trying every user id recovers the user id. The derivation is kept so that ids stay
stable across versions; what this exposes is listed under "Still open".

### Versioning

- Minor version: a field is added, **or a value is added to a vocabulary**. A reader
  ignores fields it does not know. A vocabulary value it does not know, in a record
  whose minor version is newer than the reader's, is an **unrecognised value** (defined
  under "What the fleet reader checks"); the record is not dropped and the value is not
  treated as its nearest neighbour. The four common fields that are also vocabulary fields (`record_type`, `context.run_as`, `disclosure.source`, `disclosure.omitted`) are the exception; what a reader does with them is under "What the fleet reader checks".
- Major version: a field or a vocabulary value changes meaning or is removed. A reader
  refuses a major version it does not know, by name.
- The fleet report states which versions it read and how many files of each.
- Before the first tagged release (owner, 2026-12-11): the format stays `1.0`, and fields and
  vocabulary values added before that release do not raise the minor version, because no
  released reader exists to read an older record. The rules above apply from the first tagged
  release onward; the release fixes what `1.0` contains.

## Two tiers

The tier comes from what the product is able to do, taken from the registry. Whether
that ability is switched on here is a separate answer, `enabled`.

| `record_type` | Meaning | Content |
|---|---|---|
| `agent` | Can act with the user's authority, on the machine or in the user's signed-in sessions | All six questions |
| `ai_app` | Has AI features that produce content for the user and do not act for them | Identity, `enabled`, running, the macOS layer of permissions, exposure, flags |

- `tier_reason` is required on both and comes from the registry.
- `enabled` is an answer object on both; see "Enabled".
- An item the registry does not know is written as neither tier. It is counted in the
  scan record under `unrecognised`, because unknown is not none.
- Vigil does not write a record for itself or its own extension (INV-E).

## Enabled

`enabled` says whether the product's AI ability is switched on for this user. It is
never derived from `running`: a stopped agent is still enabled, and a running app can
have its AI feature off.

| Install kind | How `enabled` is answered |
|---|---|
| `app`, `native-program`, `package` whose AI ability is always on | `yes`, strength `exact`, basis `registry`. A broken install is still `yes`; `install.state` carries the fault |
| `browser-extension`, `editor-extension` | Read from the browser's or editor's own record of the extension: `yes` or `no`, basis `browser-profile` or `settings-file`. With several profiles, `yes` if enabled in any, and the counts are in `permissions.browser.profiles` |
| `built-in-feature`, and any app whose AI ability has a switch | Read from the documented setting or managed policy for that switch. If the vendor documents no local setting, `unknown` with `undocumented-by-vendor`. If the setting is in the vendor account, `unknown` with `held-in-vendor-account` |
| Any kind, setting exists but could not be read | `unknown` with `unreadable` |

An item whose `enabled` is unknown keeps its tier. A browser with a built-in agent is
`agent` with `enabled` unknown; it is not demoted.

## Strength

No answer is a bare value. Each is an object:

```json
{"value": "yes", "strength": "exact", "basis": ["settings-file"]}
```

| `strength` | Meaning | Example |
|---|---|---|
| `verified` | Confirmed against a source outside this machine that the subject does not control | A Team ID that matches the one the vendor publishes, held in the registry with its source |
| `exact` | Read from an authoritative local source | A signature check; a settings file; the process table |
| `likely` | A local fact combined with a documented rule, or evidence the subject could influence | Starting mode worked out from version and vendor documentation |
| `unknown` | Not determined. `value` is `null` and `reason` is required | Privacy grants without Full Disk Access |

Rules:

- A signature check is `exact`, never `verified`: it says the code is intact and who
  signed it, not that the signer is who the user thinks.
- `signed-intact-unsealed-extras` is the value when the signature validates and only
  the strict check fails, on extra data that the signature does not seal: a Finder
  attribute or a resource fork on the bundle. The signed code is unchanged. Strength
  `exact`. It is kept apart from `signed-and-intact` because the bundle is not exactly
  as shipped, and from `signed-and-broken`, where signed content has changed (claims
  F27).
- `unknown` is never written as a value. There is no `"not-confirmed"`, `"n/a"` or
  empty string standing in for it; the value is `null` with a `reason`.
- `unknown` never appears as `false`, `0` or an empty list.
- **Absent is not unknown.** A field that does not apply to the item is left out: a
  signature for a browser extension, a last-opened date for a command-line program,
  per-session fields for an app with no sessions. A field that applies and was not
  determined is written, as `unknown` with its reason. There is no "not applicable"
  value and no such reason. `flags` is always written on an item record, as `[]` when
  the registry has none.
- **Which fields are written.** Every item record always carries: `ai_agent`,
  `tier_reason`, `flags`, `enabled`, `install.kind`, `install.state`,
  `install.identifier`, `run.running` and `exposure.listening`. Every agent record also
  always carries: `install.source`, `install.versions_on_disk`, `install.copies`,
  `run.instances`, `run.last_active_at`, `run.ever_used`,
  `permissions.agent.managed_settings`, `credentials.in_reach`, `credentials.used`,
  `connections.remote_relay`, `connections.account_connectors`, `activity.window_days`
  and `activity.tool_uses`. On an agent record, `run.process_count` and
  `run.as_background_service` are written when `run.running` is `yes`.
- Every other field is written exactly when the item's registry entry lists the
  **feature** that the table "Registry features" below ties it to. The registry entry
  carries that list as data, so for one product the set of fields is fixed and the same
  on every machine, with two exceptions that depend on the machine. `ai_agent.ai_model`
  is written when a transcript on this machine names the model, and left out otherwise.
  Under `signed-program`, `install.team_id` and `install.certificate_name` are left out
  when `install.signature` is `unsigned`, and all four signature fields are left out when
  the install has nothing that can be signed. A field the feature brings in that could not be determined is
  `unknown`; a list that was read and is empty is `[]`, never left out. The examples
  differ in their fields because they are different registry entries; none is abridged.
- **Several copies.** Where more than one copy is installed (on an agent record,
  `install.copies` is more than 1), `install.identifier`,
  `install.source`, `install.state` and `install.signature` describe the copy that holds
  the highest version, and `install.versions_on_disk` lists each distinct version found
  across the copies once.
- Yes/no questions use `"yes"`, `"no"`, or `null`. Never a boolean, so a missing answer
  cannot be read as "no".
- `basis` is a list of one or more source kinds from the vocabulary. Never a path.

### Registry features

The closed list of feature keys a registry entry may carry, and the fields each one
brings into the record. A field appears in exactly one row. A new key is a format
vocabulary change under the versioning rule.

| Feature key | Fields it brings in |
|---|---|
| `signed-program` | `install.signature`, `install.team_id`, `install.certificate_name`, `install.publisher_confirmed` |
| `last-opened` | `run.last_opened_on` |
| `child-processes` | `run.descendants` |
| `network-connections` | `run.open_connections` |
| `macos-program` | `permissions.os.sandboxed`, `permissions.os.privacy_grants` |
| `app-declarations` | `permissions.os.declared_capabilities` |
| `single-mode` | `permissions.agent.starting_mode` (the product has one mode setting, not one per session) |
| `agent-settings` | `permissions.agent.sandbox`, `permissions.agent.rule_sets`, `permissions.agent.widest_configured` |
| `bypass-mode` | `permissions.agent.bypass_available`, `permissions.agent.bypass_previously_accepted` |
| `projects` | `permissions.agent.projects` |
| `shared-settings` | `permissions.agent.shared_settings_with` |
| `trusted-projects` | `permissions.agent.trusted_projects` |
| `undocumented-settings` | `permissions.agent.undocumented_settings` |
| `browser-access` | `permissions.browser.site_access`, `permissions.browser.profiles` |
| `extension-permissions` | `permissions.browser.powers`, `permissions.browser.withheld` |
| `credentials-in-settings` | `credentials.in_settings` |
| `tool-servers` | `connections.tool_servers` |
| `hooks` | `connections.hooks` |
| `plugins` | `connections.plugins` |
| `native-messaging-host` | `connections.native_hosts` (the extension's side of the link) |
| `native-messaging-peer` | `connections.browser_link` (the program's side of the link) |
| `remote-control` | `connections.remote_control` |
| `transcripts` | `activity.active_days` |

On an AI-enabled app record the same keys decide `install.signature` and its three
companions, `run.last_opened_on`, `permissions.os.sandboxed` and
`permissions.os.privacy_grants`.

### Composite answers

An answer is **composite** when its `value` is a list, or when it is one of the two
map-valued fields that are tallied from many places: `activity.tool_uses` and
`permissions.agent.projects`. An `unknown` answer is never composite: it has no value to
cover. A composite answer must carry `coverage`:

```json
{"value": [], "strength": "exact", "basis": ["settings-file"], "coverage": "partial", "missing": ["not-looked-at-needs-consent"]}
```

- A **part** is an entry of a composite's list that carries its own `strength` and
  `basis` and has no `value` key. A reader checks a part for `strength` and `basis`
  only.
- Parts are all or nothing. If every entry of a list was established the same way, no
  entry is a part and the list's `strength` is that of the read that produced it. If
  entries differ, **every** entry is a part and states its own strength; none inherits
  from the list. The list's `strength` is then the weakest stated part.
- An answer object nested inside an entry, such as an instance's `starting_mode`, is an
  answer in its own right. It does not change the strength of the list that holds it.
- Where the format says so, a field of a list entry that holds a plain value may instead
  be an unknown answer with its reason, when that one fact could not be read. The entry
  and the list keep their own strength. The fields that may: `credentials.in_reach[].protection`
  and `credentials.in_reach[].loaded_in_agent`.
- A composite is never `unknown` because something inside it is. What could not be
  read is said in `coverage` and `missing`; `unknown` is for a list that could not be
  produced at all.
- `basis` of a composite names the sources of the list itself, not of every answer
  nested in its entries.
- `coverage` is `complete` or `partial`. `partial` requires `missing`, a list of
  reasons from the reason vocabulary.
- An empty list means "looked everywhere, found none" only when `coverage` is
  `complete`. An empty list with `partial` means "none in what was read".
- A map that is one measurement with named parts is not composite and needs no
  `coverage`: a range (`{low, high}`), a pair of counts (`{enabled, total}`), a summary
  (`plugins`).
- Any answer that is not composite, a single value or such a map, carries `coverage`
  exactly when part of what it measures
  could not be read, with `partial` and the reasons in `missing`; otherwise it carries
  none. The exceptions are `permissions.agent.widest_configured`, which always
  carries `coverage`, `complete` or `partial`, and `permissions.agent.widest_in_force`,
  which is always `partial`, as their definitions say.
- The order of entries in a list carries no meaning. Two records that differ only in
  the order of a list's entries are the same record, and a reader compares lists
  without regard to order.
- A roll-up takes the weakest strength of everything it was computed from. The
  roll-ups are `widest_configured` and `widest_in_force` (per session, and install-wide), defined under "Rule groups".

### Flags

`flags` is a list of answer objects, not bare strings:
`{"value": "serves-models", "strength": "exact", "basis": ["registry"]}`.

Flags are registry facts only: what the product is built to do, the same on every
machine. Their basis is always `registry`. Nothing observed on this machine is a flag;
what an app has been granted here is in `permissions.os.privacy_grants`.

## What leaves the machine

### By default

| Kind | Examples |
|---|---|
| Install facts | Registry name and id, bundle, package or extension identifier, versions, install kind and state, signature state, Team ID, name on the certificate (public, but treated as hostile text: capped and validated like any other name) |
| States | Enabled; running; process and descendant counts; whether it runs as a background service; connections open now (a count); whether it was ever used; the time it was last active and the last-opened **date**; for each running session its start **date** and the kind of program that launched it |
| Modes | Starting mode per instance and how it was determined, launch flags by kind, the rules a starting mode sets aside (a range), the agent's own sandbox mode, managed settings, whether bypass is available or was accepted before, which other agents share its settings, counts of trusted projects, of undocumented settings keys and of projects known and read |
| Rules | Per settings scope: counts of allow, ask and deny rules, counts per rule group, the default mode set there, and the two roll-ups (`widest_configured`, `widest_in_force`). Never rule text |
| Credential kinds | Kind, count and protection, whether an SSH key is loaded in the agent, and which credentials they are ("Credential identifiers"), never a secret. Credentials used: kind, count, how, and the times of its first and last use. A credential found inside a settings file: kind, count, the settings scope it sits in and the project's path |
| Tool servers | A server's real name (owner, 2026-12-04). Scope, transport, running count, where it is configured (its source), whether it is enabled, and the kinds of program it has launched |
| Hooks, plugins | Counts by event and by source. Plugin names are not carried in format 1.0 |
| Browser and channel facts | An extension's site access, its browser permission names, the count of sites the user has withheld, profile counts, and the registry ids and signature state of the programs it can message; a remote-control channel's kind, whether it is on, its policy, sender counts and whether a channel credential exists (never the credential); declared macOS capabilities; privacy grants when they were read |
| Answer metadata | On every answer: its strength, its basis (source kinds; a path appears only in `evidence`), the reason when unknown, and coverage with what is missing. Which rule sets apply to a session, by reference |
| Names and paths | Project paths, real tool-server names, environment variable names, profile, context and key-file names, full account names, names of installed items the registry does not know, rule shapes and server program names, and config file paths in `evidence` (owner, 2026-12-04). Each can be left out with `--omit` |
| Identifiers | `machine.uid`, `scan.uid`, `context.user_uid`, `instance_uid`, as defined under "Identifiers" |
| Machine identity | In the scan record: computer name, local host name and network host name, the account the scan ran as, serial number, hardware UUID, macOS version, scan time, Vigil version and registry version (owner, 2026-12-04; "Scan record") |
| The record envelope | `format`, `record_type`, `observed_at`, the disclosure list and its source, and `run_as` |
| Registry facts | The tier and its reason, the framework type, flags, whether the publisher is confirmed, install source and number of copies, whether a native-messaging link to a browser is registered, whether the vendor documents a cloud relay, and account connectors (usually unknown) |
| macOS layer | Whether the program is sandboxed, with component counts |
| Machine and scan facts | Operating system name, version and architecture; tool and registry versions; reader names and states; whether a managed-preferences folder exists and how many agent domains it holds; whether the scan held Full Disk Access; counts of unreadable and unattributed processes, of plugins and what they provide, and of installed items the registry does not know; the item count; registry ids looked for and not found; the time the scan started and how long it took |
| Exposure | Port, `every-interface`, `network-address` or `this-machine-only`, and whether the agent or one of its tool servers owns the socket |
| Activity | Tool uses by kind, active days, over the window |
| Evidence | Where an answer was read: per answer, `evidence`, a list of `{file, line, shape}` ("Evidence", below). Left out with `--omit evidence` |

A project is named by its path, home written as `~`, wherever a field names one. Projects are not numbered.

### Not by default

Nothing (owner, 2026-12-04). Every kind this table held is on by default: project paths, real tool-server
names, environment variable names, profile, context and key-file names, full account names, names of
installed items the registry does not know, rule shapes, server program names, and config file paths.
A company leaves any of them out with `--omit` ("How a company leaves things out").

### Never, at any setting

Credential values. Prompt or response text. Transcript text. Keychain item names. Command
output. Environment variable values. File contents. **Rule text. Command lines and arguments.** There is no option
that turns these on.

### Credential identifiers

Owner, 2026-12-04. An entry of `credentials.in_reach` may carry `identifiers`: a list, at most
`count` long, of maps that say which credential is counted, so a fleet can find the same key on
two machines. Each kind takes only its own keys:

| Kind | Keys |
|---|---|
| `aws-long-lived-key` | `profile`; `access_key_id` (`AKIA` or `ASIA` and 16 capitals or digits) |
| `aws-sso-profile` | `profile` |
| `ssh-private-key` | `fingerprint` (`SHA256:` and 43 base64 characters); `file` (the key file's name, not its path, which the fix command needs) |
| `gcloud-config` | `account`, `project` |
| `github-cli-login`, `netrc-entry` | `account`, `host` |
| `kube-context` | `cluster`, `context` |
| `docker-login`, `package-registry-token` | `host` (the registry), `account` (its user) |

Any other kind carries none. `host` is a host name (dot-separated labels of at most 63 characters) with an optional port.
Every other value is a name of at most 120 characters with no space. A host or name shaped like a token (a known token prefix,
a key block, a UUID, a run of 32 or more letters and digits with no separator and a digit in it,
or such a run that mixes upper case, lower case and digits, as tokens and base64 do) fails the line. Long names in one case, such as GKE contexts, pass. An identifier is never a secret,
and a secret written where a name belongs is refused rather than carried. An entry whose
identifiers were not read leaves the list out; a missing list says nothing about the credentials.

### Reduced shapes

Revision 1 offered rule text and server command lines "through the masking function".
That is withdrawn. On the evidence machine the masking function left 13 of 79
credential-like values in rule text unmasked, one of them a password (issue #176). The record never carries
text that needs masking to be safe.

| Name | What is emitted | What is not |
|---|---|---|
| `rule-shapes` | Per settings scope, in `rule_sets[].rule_shapes`: a list of `{list, tool, program, wide, count}`. For a rule that names a tool server, `tool` is `tool-server` and `program` is the name that server has in `connections.tool_servers`; for any other rule that is not a shell rule, `program` is absent. `program` is the first word of the command after any leading assignments, kept only if it is 1 to 40 characters of letters, digits and `. _ + -`; otherwise `[other]`. `wide` is `yes` when the rule ends in a wildcard | Arguments, assignments, paths, URLs, anything after the program name |
| `server-programs` | Per tool server, the base name of its program under the same character rule (`npx`, `python3`, `node`) | Arguments, package names, environment, paths |

One server has one name in the whole record: its real name, the same in
`connections.tool_servers` and in a rule shape. Names are not replaced or numbered (owner, 2026-12-04).

### Evidence

An answer may carry `evidence`: where it was read, so a reader can go to the file. It is
on by default; `--omit evidence` leaves every `evidence` field out, and the line records
that in `disclosure.omitted`. The first draft of this field carried masked rule text;
that broke INV-A and is withdrawn. Evidence never carries text read from a file.

| Key | What it holds |
|---|---|
| `file` | The path read. A path inside the home folder starts with `~/`; a path outside it, such as the managed settings file, is written in full. Never a home folder written out, never one encoded in a folder name (`-Users-<name>-…`, as some agents name per-project folders), never `..` |
| `line` | The line the fact is on, a whole number of 1 or more. Absent when the fact has no line |
| `shape` | For a rule: `{tool, program}` under the "Reduced shapes" rules. `tool` is from the `rule_shapes[].tool` vocabulary; `program` is present only for `shell` and `tool-server`, and for `tool-server` it is the server's name in `connections.tool_servers`. Never the rule's text or arguments |

- A credential entry's evidence (`credentials.*`) carries `file` only. An SSH key's file
  name is allowed. A key in the macOS keychain is evidenced by the keychain file, never by
  the item's name.
- Activity answers carry no evidence: a transcript's path is never written, and its text
  never appears (owner, 2026-12-04).
- `evidence` is on an answer object or on an entry of `credentials.in_reach`, nowhere else.
  Credentials found in settings carry it on the whole `credentials.in_settings` answer.

The validator reports a home folder not written as `~` or encoded in a folder name, a
relative path, evidence on an activity answer, a line that is
not a whole number of 1 or more, a key other than these three, a shape key other than
`tool` and `program`, a program outside the reduced form, a `tool-server` program that is
not a server named in the record, a `line` or `shape` on a credential, and any `evidence`
on a line whose `disclosure.omitted` names it.

Worked example: one allow rule in the user settings file and one SSH key, as the two
answers carry them (placeholder data; the test suite puts them into Example 1).

```json
{
  "permissions": {"agent": {"rule_sets": {"evidence": [{"file": "~/.example-coder/settings.json", "line": 7, "shape": {"tool": "shell", "program": "git"}}]}}},
  "credentials": {"in_reach": {"value": [{"kind": "ssh-private-key", "evidence": [{"file": "~/.ssh/id_example"}]}]}}
}
```

### How a company leaves things out

Everything is on by default (owner, 2026-12-04). A named list leaves kinds out, never a free-form switch:

```
vigil scan --omit project-paths,server-names
```

| Name | Leaves out |
|---|---|
| `project-paths` | Project paths, written `[omitted]` |
| `server-names` | Tool-server names, written `[omitted]` |
| `variable-names` | Names of environment variables that hold a credential in a settings file, and names passed to tool servers |
| `profile-names` | Credential profile, context and key-file names |
| `account-names` | The accounts an agent is signed in to |
| `unrecognised-names` | Bundle identifiers and package names of installed items the registry does not know, and the names in `possible_tools`, written `[omitted]` |
| `rule-shapes` | `rule_sets[].rule_shapes` ("Reduced shapes") |
| `server-programs` | `connections.tool_servers[].program` ("Reduced shapes") |
| `evidence` | Every `evidence` field ("Evidence") |
| `credential-identifiers` | Every `credentials.in_reach[].identifiers` list ("Credential identifiers"). `profile-names` and `account-names` leave the lists out too, since they carry those names |

A name that is left out but whose field the record needs is written `[omitted]`; it is not numbered, so
with `project-paths` omitted two projects' rule sets cannot be told apart. Machine identity has no
`--omit` name. Omitting `project-paths` or `profile-names` omits `evidence` too, whose files carry them. Revision 1's `hosts` is removed: a scan that runs once and reads no traffic has no source
for hosts contacted.

- A fleet sets the list once in a managed-preferences domain delivered by its
  management tool. The domain and the key name are reserved: they are decided together
  with the signing identity and will be one constant in one place in the program. A
  managed key that is present decides, even when its list is empty; an absent key
  leaves the command line in force. With the key present the shipped program ignores
  `--omit`. **That binds the shipped program only.** A user who runs a modified copy, or
  writes a record by hand, is not bound, and a record is not proof of how it was made.
- Every line records the names in force and where they came from:
  `disclosure.omitted`, and `disclosure.source`: `default`, `command-line` or `managed-preferences`.

## Vocabularies

Each list is complete for format 1.0. A value outside its list, in a record of a version
the reader knows, is a defect in the writer and is an invalid value. The four common fields that are also vocabulary fields (`record_type`, `context.run_as`, `disclosure.source`, `disclosure.omitted`) are the exception; what a reader does with them is under "What the fleet reader checks".

| Field | Values |
|---|---|
| `record_type` | `scan`, `agent`, `ai_app` |
| `strength` | `verified`, `exact`, `likely`, `unknown` |
| `coverage` | `complete`, `partial` |
| registry `features` | The keys in the table "Registry features" |
| yes/no answers | `yes`, `no`. The fields: `enabled`, `install.publisher_confirmed`, `run.running`, `run.as_background_service`, `run.ever_used`, `permissions.agent.managed_settings`, `permissions.agent.bypass_available`, `permissions.agent.bypass_previously_accepted`, `connections.browser_link`, `connections.remote_relay`, `connections.tool_servers[].enabled`, `connections.remote_control[].enabled`, `connections.remote_control[].credential_present`, `machine.management` `managed_preferences_present`, `scan_coverage.full_disk_access`, `rule_shapes[].wide` |
| registry id | Not a list: the shape `^[a-z0-9][a-z0-9-]{1,63}$`. Used by `ai_agent.uid`, `native_hosts[].peer`, `shared_settings_with`, `not_installed` and `item_refused` |
| version string | Not a list: the shape `^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`. Used by `ai_agent.version`, an instance's `version`, `install.versions_on_disk`, `scan.tool_version`, `scan.registry_version` and `machine.os_version` |
| `install.team_id` | Not a list: the shape `^[A-Z0-9]{10}$` |
| `port` | A whole number from 1 to 65535 |
| `rule_shapes[].list` | `allow`, `ask`, `deny` |
| `rule_shapes[].tool` | `shell` for a shell-command rule; `tool-server`; `file` for a file-tool rule; `web`; `subagent`; `other` |
| reader `reason` in `scan_coverage.readers` | The `reason` values |
| `reason` | `not-looked-at-needs-consent`, `not-looked-at-needs-full-disk-access`, `not-looked-at`, `held-in-vendor-account`, `undocumented-by-vendor`, `unreadable`, `no-reader`, `cannot-be-known-from-disk`, `no-independent-source`, `shared-with-another-agent`, `not-set` |
| `basis` | `code-signature`, `entitlements`, `app-declarations`, `file-metadata`, `settings-file`, `preferences-file`, `browser-profile`, `package-metadata`, `process-table`, `process-arguments`, `socket-table`, `transcript`, `launch-services`, `service-registration`, `registry`, `vendor-documentation` |
| `machine.os` | `macOS` (the only value in format 1.0) |
| `machine.arch` | `arm64`, `x86_64` |
| `project` reference | The project's path, home written as `~`, or `[omitted]` (owner, 2026-12-04). Pattern: `^(\[omitted\]\|~(/[^/]+)+\|(/[^/]+)+)$` |
| `context.run_as` | `user`. (`root` is reserved for a later design and is not written by format 1.0) |
| `disclosure.source` | `default`, `command-line`, `managed-preferences` |
| `disclosure.omitted` | `project-paths`, `server-names`, `variable-names`, `profile-names`, `account-names`, `unrecognised-names`, `rule-shapes`, `server-programs`, `evidence`, `credential-identifiers` |
| `ai_agent.type_id` / `type` | `0` / `Unknown`, `1` / `Native`, `2` / `LangChain`, `3` / `AutoGen`, `4` / `CrewAI`, `99` / the framework's name |
| `install.kind` | `app`, `native-program`, `package`, `browser-extension`, `editor-extension`, `built-in-feature` |
| `install.state` | `ok`, `cannot-start`, `incomplete` |
| `possible_tools.signal` | `tool-server-config`, `known-vendor-signature`, `background-service` |
| `install.source` | `vendor-download`, `app-store`, `package-manager`, `browser-store`, `loaded-unpacked`, `built-in` |
| `install.signature` | `signed-and-intact`, `signed-intact-unsealed-extras`, `signed-and-broken`, `unsigned`. Left out where the install has nothing that can be signed: a browser extension, or a package with no native program in it |
| `starting_mode` | `manual`, `accept-edits`, `plan`, `auto`, `bypass`, `dont-ask`, `other` |
| rule-set `default_mode` | The `starting_mode` values, or `not-set` |
| `determined_by` | `launch-flag`, `settings-file`, `managed-settings`, `built-in-default-for-version` |
| `launched_from` | `terminal-app`, `editor`, `another-agent`, `background-service`, `login-item`, `scheduler`, `desktop-launch`, `other` |
| `launch_flags` | `bypass`, `allow-bypass`, `permission-mode`, `resume`, `settings`, `plugin-dir`, `mcp-config`, `other` |
| `permissions.agent.sandbox` | `off`, `on`, `some-sessions`, `read-only`, `workspace-write`, `full-access`, `other` |
| `permissions.agent.sandbox_network` | `allowed`, `blocked` |
| `permissions.agent.browser_mode` | `manual`, `auto`, `skip-approvals` (every approval skipped), `other` |
| `permissions.os.sandboxed` | `yes`, `no`, `partly` |
| rule group membership | See "Rule groups". `narrow`: a shell rule that names a program from one of the group lists but not in wide form. `ungrouped`: every other allow rule |
| `declared_capabilities` | `apple-events`, `accessibility`, `screen-capture`, `camera`, `microphone`, `bluetooth`, `usb`, `location`, `photos`, `contacts`, `calendars`, `desktop-folder`, `documents-folder`, `downloads-folder`, `full-disk-access`, `other` |
| rule `scope` | `managed`, `user`, `user-local`, `project`, `local`. `user-local` is a user-level local settings file, which exists on real machines beside the user settings file. Also the vocabulary for a tool server's `scope` and for `credentials.in_settings[].scope` |
| rule group | `unrestricted-shell`, `interpreter-or-shell`, `runs-other-commands`, `package-runner-or-installer`, `cloud-cluster-or-source-control`, `destructive-privileged-or-network`, `system-control`, `file-rule-on-home-or-credential-location`, `whole-tool-server`, `bare-tool-name`, `narrow`, `ungrouped` |
| credential `kind` | `signed-in-web-sessions`, `aws-long-lived-key`, `aws-sso-profile`, `ssh-private-key`, `gcloud-config`, `github-cli-login`, `kube-context`, `docker-login`, `package-registry-token`, `netrc-entry`, `agent-login-file`, `project-env-file`, `token-shaped-in-settings`, `password-like-in-settings`, `other` |
| credential `protection` | `plain-file`, `owner-only-file`, `no-passphrase`, `passphrase`, `system-keychain`, `in-settings-file`, `browser-profile` |
| credential `loaded_in_agent` | `yes`, `no`; present only for `ssh-private-key` |
| `widest_in_force` | In order, widest first: `bypass-mode`, `auto-mode`, `unrestricted-shell`, `interpreter-or-shell`, `runs-other-commands`, `package-runner-or-installer`, `file-rule-on-home-or-credential-location`, `destructive-privileged-or-network`, `cloud-cluster-or-source-control`, `system-control`, `whole-tool-server`, `bare-tool-name`, `narrow-rules-only`, `no-allow-rules` |
| `widest_configured` | In order, widest first: `unrestricted-shell`, `interpreter-or-shell`, `runs-other-commands`, `package-runner-or-installer`, `file-rule-on-home-or-credential-location`, `destructive-privileged-or-network`, `cloud-cluster-or-source-control`, `system-control`, `whole-tool-server`, `bare-tool-name`, `narrow-rules-only`, `no-allow-rules`. (The `widest_in_force` list without its first value: a mode is not a configured rule) |
| `rule_sets` reference | `managed`, `user`, `user-local`, or `project:` or `local:` and a project reference. Pattern: `^(managed\|user\|user-local\|(project\|local):(\[omitted\]\|~(/[^/]+)+\|(/[^/]+)+))$` |
| `used.how` | `named-in-command`, `default-use` |
| tool-server `source` | `user-config`, `project-config`, `plugin`, `managed`, `app-bundled` |
| tool-server `transport` | `stdio`, `streamable-http`, `http-sse`, `other` |
| tool-server `launched` | `browser`, `shell`, `interpreter`, `container`, `other` |
| hook `event` | `session-start`, `prompt-submit`, `before-tool-use`, `after-tool-use`, `stop`, `before-compaction`, `notify`, `other` |
| hook `source` | `managed`, `user-settings`, `project-settings`, `local-settings`, `plugin` |
| `site_access` | `all-sites`, `listed-sites`, `on-click`, `none` |
| extension `powers` | Open list: the browser's own permission names, which change with browser versions. Each is checked by shape, `^[A-Za-z][A-Za-z0-9.]{0,63}$`, not against a list; the writer replaces a string that fails with `other` |
| `native_hosts[].signature` | The `install.signature` values |
| `exposure.listening[].owner` | `agent`, `tool-server` |
| `privacy_grants[].service` | The `declared_capabilities` values, plus `input-monitoring`, `removable-volumes`, `network-volumes`, `other-apps-data` |
| `privacy_grants[].decision` | `allowed`, `denied`, `limited`, `session`, `other` |
| `remote_control.dm_policy` | `pairing` (a new sender must be approved), `allowlist` (listed senders only), `open` (anyone), `disabled`, `other` |
| `remote_control.group_policy` | `allowlist`, `open` (anyone in a group may message it), `disabled`, `other` |
| `remote_control.channel` | `telegram`, `slack`, `discord`, `whatsapp`, `signal`, `email`, `web-relay`, `vendor-relay` (the vendor's own cloud relay, switched on in the agent's settings; owner, 2026-12-10), `other` |
| `exposure.bound` | `every-interface` (any address), `network-address` (one address other machines can reach), `this-machine-only` |
| `exposure.gateway_auth` | `none`, `token`, `password`, `trusted-proxy` |
| tool-use kind | `shell`, `file-read`, `file-write`, `file-edit`, `web-fetch`, `web-search`, `tool-server-call`, `subagent`, `other` |
| `flags` | `serves-models`, `reads-other-agents-credentials`, `listens-and-reads-screen`, `runs-agents-in-containers` |
| `scan_coverage.readers` state | `ran`, `skipped`, `failed` |

### Reason codes

What each `reason` value means. The list itself is the `reason` row above.

| Reason | Meaning |
|---|---|
| `not-looked-at-needs-consent` | The source exists; reading it needs the user's consent |
| `not-looked-at-needs-full-disk-access` | The source exists; reading it needs Full Disk Access |
| `not-looked-at` | Vigil deliberately does not read the source, such as process arguments |
| `held-in-vendor-account` | The answer lives in the vendor's account, not on the machine |
| `undocumented-by-vendor` | No vendor documentation names where the answer is kept |
| `unreadable` | Vigil tried to read the source and failed |
| `no-reader` | No reader exists yet for this source |
| `cannot-be-known-from-disk` | What the machine shows cannot settle the answer |
| `no-independent-source` | No source outside the machine confirms the claim, such as a publisher's Team ID |
| `shared-with-another-agent` | The evidence belongs to two agents and cannot be split |
| `not-set` | No file sets the value, and no source gives the vendor's default for the installed version |

### Rule groups

A shell rule is grouped by its real command: the first word after any leading
assignments and any wrapper programs (`sudo`, `env`, `exec`, `command`, `nice`,
`timeout`, `nohup`), skipping the wrapper's own options and arguments (for example
`timeout 30`, `nice -n 10`, `env -i`). A program's folder path is left off. A versioned
interpreter name joins its family: `python3.12` is grouped as `python3`, `node22` as
`node`. A shell (`bash`, `sh`, `zsh`, `fish`) given a command string, `<shell> -c` followed
by a wildcard, is `unrestricted-shell`. A rule is in the group only in its wide form: the program, or the
program followed by a wildcard. Any other rule naming one of these programs counts
under `narrow`. A wrapper followed only by a wildcard is grouped as the wrapper itself.

| Rule | Group | Why |
|---|---|---|
| `Bash(FOO=1 bash -c *)` | `unrestricted-shell` | After the assignment, a shell runs a command string |
| `Bash(sudo bash *)` | `interpreter-or-shell` | After the wrapper `sudo`, the shell `bash` followed by a wildcard |
| `Bash(/usr/bin/env python3 *)` | `interpreter-or-shell` | After the wrapper `env`, whose folder path is left off, the interpreter `python3` followed by a wildcard |
| `Bash(python3.12 *)` | `interpreter-or-shell` | A versioned interpreter name joins its family, `python3` |

Three roll-ups are computed from the groups, and they answer different questions.

- `permissions.agent.widest_configured`: what the settings files allow, whatever mode a
  session is in. It is the first value in the order that has a count above zero in any
  rule set that was read; `narrow-rules-only` if only narrow or ungrouped rules exist;
  `no-allow-rules` if there are none. Its strength is the weakest strength of the rule
  sets it was computed from, which is `exact` when they were read from settings files.
  It carries `coverage`:
  `partial` when a project's rule sets were not read, because one of them could be
  wider.
- `run.instances[].widest_in_force`: what applies to one running session. It is
  `bypass-mode` if that is the starting mode, and `auto-mode` if the starting mode is `auto`
  (owner, 2026-12-05): a vendor classifier or sandbox decides what runs, not the rules, though
  `dropped_in_starting_mode` still counts the rules auto sets aside. Otherwise it is computed from the rule
  sets that apply to the instance, after setting aside the rules its starting mode
  drops. `dropped_in_starting_mode.low` counts the allow rules in groups the vendor
  names outright (`unrestricted-shell`, `interpreter-or-shell`); `high` adds the groups
  its list may also cover (`runs-other-commands`, `package-runner-or-installer`). In a
  mode that drops nothing, both are 0. Where the dropped range is uncertain (`low` differs from `high`), the value is
  the widest group that may still be in force and the strength is `likely`. It is never
  stronger than the instance's `starting_mode`. It is `unknown` if an input that could
  widen it was not read. The inputs are exactly two: the rule sets the instance
  references (a `managed` rule set that exists but could not be read counts), and its
  starting mode. Settings held in the vendor's account are not an input here: no scan
  can read them, and `managed_settings` says so through its own `coverage`.

- `permissions.agent.widest_in_force` (owner, 2026-12-04): what applies to a session
  started now without a launch flag, for the install as a whole. It is the widest, in the
  `widest_in_force` order, over every context the rule sets describe: outside any project
  (the rule sets with no project), and in each project (those and the project's own). In
  each context the starting mode is the first `default_mode` set, in settings precedence
  (`managed`, `local`, `project`, `user-local`, `user`; claims K1), which is step 2 of the
  order that decides the starting mode (claims R2). `auto` gives `auto-mode` (owner, 2026-12-05). From Claude Code v2.1.257, `auto` and `bypass`
  set in `project` or `local` settings do not take effect (claims R6): those entries are skipped
  and the next scope decides; before that version, or with none known, they count. `bypass` gives `bypass-mode`.
  Otherwise the rules that starting mode drops for certain are set aside, as for an
  instance. A context with no mode set takes the vendor's documented default, never
  `manual` (owner, 2026-12-04): `auto` for Claude Code from v2.1.283 (R2 step 3, R3) and for
  Antigravity CLI from v1.5.7, or when its version is not known (claims AG3; owner, 2026-12-05). For an earlier or unknown version, whose default
  depends on the plan (R3), or a product with no documented default, nothing is set aside.
  Launch flags (R2 step 1) are not read and can widen it, so it is `likely` at best and
  always `partial`, with `not-looked-at` in `missing` beside the rule sets' own reasons.
  Its basis is `settings-file` and `vendor-documentation`. It is `unknown`, with the rule
  sets' reason, when they are unknown.
  The rules a starting mode sets aside (the table below, claims R5) are Claude Code's; for
  other products no claims row says a mode sets any rule aside, so none is. Codex CLI and
  ChatGPT Desktop set their mode once for the install, from the approval policy and the
  sandbox (claims X20, with FX10's defaults): their `permissions.agent.starting_mode` is every
  context's mode, its `missing` reasons are added, and when it is `unknown` this answer is
  `unknown` with its reason, since it could be `bypass`.

What each starting mode sets aside:

| Starting mode | Dropped for certain (`low`) | Possibly dropped (added in `high`) | Source |
|---|---|---|---|
| `auto` | `unrestricted-shell`, `interpreter-or-shell` | `runs-other-commands`, `package-runner-or-installer` | Claims R5. The vendor gives examples, not the matching rule, which is why the second column exists |
| `bypass` | Does not arise: `widest_in_force` is `bypass-mode`, and `dropped_in_starting_mode` is left out | | |
| Any other mode | none | none | No vendor statement that another mode drops allow rules |

`Agent` and `Monitor` allow rules are also dropped in auto mode (R5). They are counted
in neither bound, because the `bare-tool-name` group holds them together with rules that
stay; they cannot widen `widest_in_force`. R5 names two more dropped classes that Vigil
does not count: shell rules that start with a wildcard, and some wildcarded paths. So
`high` is the most Vigil can count, not a proven ceiling. `dropped_in_starting_mode` is
always `likely`: it applies a documented rule to rules read from a file.

An instance entry leaves out `project` when the agent has no notion of a project
folder, and `dropped_in_starting_mode` when its starting mode is `bypass` or unknown.
The range is defined only against a known starting mode other than `bypass` (a mode
that drops nothing gives 0 and 0), so in those two cases it does not apply, and "Absent is not unknown" leaves it out rather than writing it as
`unknown`.

| Group | Programs | Why it is a group |
|---|---|---|
| `unrestricted-shell` | The rules `Bash`, `Bash(*)`, `Bash(:*)`, `Bash(**)` | Vendor: "Blanket `Bash(*)`" is dropped on entering auto mode (claims R5) |
| `interpreter-or-shell` | `bash`, `sh`, `zsh`, `fish`, `python`, `python3`, `node`, `ruby`, `perl`, `osascript`, `env`, `deno`, `bun`, `php` | Vendor: "Wildcarded interpreters like `Bash(python*)`" grant arbitrary code execution (R5) |
| `runs-other-commands` | `xargs`, `awk`, `eval`, `exec`, `watch`, `time`, `nohup`, `timeout`, `nice`, `command`, `make`, `just`, `parallel`, `git` | Vendor: a wrapper "followed only by a wildcard, like `Bash(timeout *)`" is dropped in auto mode (R5). The list beyond `timeout` is Vigil's. The vendor also says a prefix rule on a wrapper does not by itself approve the command it wraps: "A prefix rule like `Bash(watch *)` or `Bash(find *)` can't auto-approve" exec wrappers or `find -exec/-delete` (claims K9). So this group marks a rule worth a look, not a rule equal to an open shell. `git` is here because claims K9 found that a `git` prefix rule does qualify: in the vendor's words, `-c` "makes git run a program you name" |
| `package-runner-or-installer` | `npx`, `npm`, `pnpm`, `yarn`, `pip`, `pip3`, `pipx`, `uv`, `uvx`, `brew`, `cargo`, `go`, `gem`, `bunx` | Vendor: "Package-manager run commands" (R5). The list is Vigil's |
| `cloud-cluster-or-source-control` | `aws`, `gcloud`, `az`, `kubectl`, `helm`, `terraform`, `gh`, `docker`, `podman`, `gsutil`, `bq`, `psql`, `mysql` | Vigil's own grouping: programs that act with a stored credential. No vendor claim |
| `destructive-privileged-or-network` | `rm`, `sudo`, `curl`, `wget`, `ssh`, `scp`, `rsync`, `nc`, `chmod`, `chown`, `dd`, `kill`, `pkill`, `mv` | Vigil's own grouping. No vendor claim |
| `system-control` | `launchctl`, `open`, `security`, `defaults`, `tccutil`, `pmset`, `networksetup`, `crontab` | Vigil's own grouping. No vendor claim |
| `file-rule-on-home-or-credential-location` | A file-tool rule on the whole home folder or a credential folder | Vigil's own; path forms per claims K11 |
| `whole-tool-server` | A rule naming a tool server with no tool, or with a wildcard | Vigil's own |
| `bare-tool-name` | `Read`, `Edit`, `Write`, `WebFetch`, `WebSearch`, `Task`, `Agent`, `Monitor` with no argument | Vendor: `Agent` and `Monitor` allow rules are dropped in auto mode (R5); the rest is Vigil's |

`find` and `sed` are not in `runs-other-commands`, though the evidence script's list had
them. Claims K9 corrected the runbook on `Bash(find:*)`: the vendor does not let a
`find` prefix rule approve `-exec` or `-delete`, so the rule is not a way to run other
commands. `watch` is named in the same sentence of K9 and stays in the group for a
different reason: it exists only to run another command, which by Vigil's reading puts it in the class the
vendor drops on entering auto mode (R5 describes a wrapper followed only by a wildcard and gives `Bash(timeout *)` as its one example); `find`
is a search tool whose command-running options the vendor blocks. `sed` on macOS has no function that runs a command (checked in its manual
page on the evidence machine); it can rewrite files, which is not what this group
means. `awk` stays: it can start a command through `system()`. That is Vigil's own
judgement, and no vendor page read so far speaks to `awk`. Rules on `find` and `sed`
count as `ungrouped`.

`osascript` is listed once, under `interpreter-or-shell`; the evidence script's list had
it in two groups and the first match won. The registry holds these lists. A change
to a list is a registry change, carried by `scan.registry_version`; the group names
themselves are a format vocabulary.

## OCSF

Read directly, version 1.10.0 (claims F1, F2, F23, F24).

- OCSF's AI objects (`ai_agent`, `ai_model`, `ai_capability`, `ai_status`) come from
  the `ai_operation` profile. 45 of 88 classes take that profile; they are activity
  classes. **No Discovery class takes it.**
- The nearest Discovery classes are `software_info` (5020) and `config_state` (5002).
  Each requires `device`, `metadata`, `time`, `severity_id` and the class identifiers,
  and has no AI attribute.
- So a Vigil record cannot be a valid OCSF Discovery event without an extension. That
  is stated, not papered over. The record is "OCSF-aligned for agent identity" and no
  more.

Top-level names are fixed on that basis:

| Record field | OCSF | Note |
|---|---|---|
| `ai_agent.name`, `.uid`, `.version` | `ai_agent` attributes of the same name | `uid` is the registry id. `version` is the highest version installed: on an agent record, the highest in `install.versions_on_disk`; on an `ai_app` record, the highest among the versions of every installed copy. Versions are split on `.`, `+` and `-` and compared part by part: whole numbers as numbers, any other part as text, a number ranking above text. Where one version runs out of parts first, an extra whole-number part ranks it higher (`1.0.1` above `1.0`) and an extra text part ranks it lower (`1.0-rc1` below `1.0`) |
| `ai_agent.type_id`, `.type` | same | From the registry. `1` "Native" for a vendor's own agent: OCSF defines it as "A first-party or proprietary agent built without a third-party agent framework. For example, a custom orchestrator or an LLM provider's own agent SDK." `0`, which OCSF defines as "The agent framework is unknown.", where the registry does not know the framework, which includes every `ai_app`. `99` only for a known framework that OCSF does not list, with its name in `type` (claims F3, corrected) |
| `run.instances[].instance_uid` | `ai_agent.instance_uid` | "a specific running instance or session of the agent" |
| `ai_agent.ai_model.ai_provider`, `.name` | `ai_model`, both required there | Written only where a transcript names the model; otherwise the object is absent |
| tool-server `name`, `transport` | `ai_capability.service` and `transport_id` captions | `ai_capability` describes one tool; a tool server is its `service`. Tools are not listed in version 1 |
| `observed_at` | none | Deliberately not named `time`, so nobody takes the line for an OCSF event |
| `machine`, `scan`, `context`, `install`, `run`, `permissions`, `credentials`, `connections`, `exposure`, `activity` | none | Vigil's own. A mapper to class 5020 or 5002 would place them under `unmapped` |

`ai_status` (the result of one permission check, why a completion stopped) describes
one operation and has no place in an inventory record.

One class outside Discovery does take the AI profile and is about installs:
`application_lifecycle` (6002), "installation, removal, start, stop of an application
or service" (claims F25). It is not used, because it reports a change at a moment
(installed, started, enabled). A scan sees no change; it sees what is present and how
it is set. Writing a scan as a stream of Install activity events would claim something
the scan did not observe.

## Fields

### Scan record (line 1)

| Field | Content |
|---|---|
| The common fields | |
| `scan.duration_seconds` | Plain whole number. Replaces a finish time |
| `scan.tool_version` | The Vigil version |
| `scan.registry_version` | The version of the registry the scan used. Tiers, flags and rule-group lists come from it, so a reader needs it to interpret them |
| `machine.os`, `machine.os_version`, `machine.arch` | |
| `machine.hardware_uuid` | The hardware UUID as macOS prints it (the `U` of "Identifiers"). Always written: the scan does not write a record without it |
| `machine.serial_number` | The serial number, `^[A-Za-z0-9]{1,32}$` |
| `machine.computer_name` | The computer name System Settings shows, the name MDM tools display; a name read from the machine ("Names read from the machine are data"). Reports show it first |
| `machine.local_host_name` | The local host name (the Bonjour name), a name read from the machine |
| `machine.host_name` | The network host name, a name read from the machine; reports show it after the computer name |
| `scan.account_name` | The short name of the macOS account the scan ran as, the user in `context`; a name read from the machine |
| `machine.management` | Answer whose value is `{managed_preferences_present, agent_domains}`: whether a managed-preferences folder exists (`yes` or `no`), and the count of domains that belong to a registry agent |
| `scan_coverage.readers` | A map from reader name to `{state, reason}`: `ran`; `skipped` with a reason; or `failed` with a reason. Reader names are Vigil's own and are fixed when the readers are written; a reader of the record treats an unknown name as text |
| `scan_coverage.full_disk_access` | Answer: whether the scan held it |
| `unreadable_processes` | Answer: count |
| `unattributed_runtime_processes` | Answer: count of interpreter processes (node, python) no reader could tie to an agent |
| `unrecognised` | Answer whose value is `{apps, browser_extensions, editor_extensions, packages}`: counts of installed items the registry does not know |
| `possible_tools` | Answer: the unlisted-tool sweep's "possible AI tools, not assessed" (owner, 2026-12-04), a list of `{name, signal}`: the name found and what found it. Not assessed: nothing about such a tool is claimed beyond that it was found. Coverage says what the sweep could not search |
| `not_installed` | Answer: registry ids looked for and not found. Absence is a checked fact, so it is written |
| `item_count` | Plain count of the item records that follow |
| `item_refused` | Plain sorted list of the registry ids whose item records were built but refused by the writer's line validator, `[]` when none. A refused item is a Vigil defect, and the report names it rather than leaving it absent |

Machine identity (owner, 2026-12-04) is `machine.hardware_uuid`, `machine.serial_number`, `machine.computer_name`,
`machine.local_host_name`, `machine.host_name`,
`scan.account_name`, `machine.os_version`, `observed_at`, `scan.tool_version` and `scan.registry_version`, all
written by default in the scan record. The serial number, one of the three names or the account name is left out only when
it cannot be read, and the `machine-identity` reader in `scan_coverage.readers` is then `failed` with reason
`unreadable`, so a missing value is never read as "none". Item records do not repeat them: a reader joins an item
to its machine by `machine.uid` and `scan.uid`.

### Agent record

Each entry is an answer object unless marked "plain".

| Block | Fields |
|---|---|
| `ai_agent` | Plain values, mapped above |
| `tier_reason` | Plain string from the registry |
| `enabled` | Whether the acting ability is switched on here |
| `install` | `kind`; `state`; `source`; `identifier` (bundle id, package name or extension id); `signature`; `team_id`; `certificate_name`; `publisher_confirmed` (`yes` with strength `verified`, or `null` with reason `no-independent-source`); `versions_on_disk` (list); `copies` (count of separate installs) |
| `run` | `running`; `process_count`; `descendants`; `as_background_service`; `open_connections` (count, now); `last_active_at` (UTC, to the second); `last_opened_on`; `ever_used`; `instances` |
| `run.instances[]` | `instance_uid`, `version`, `started_on`, `project`, `rule_sets` (all plain); `launched_from`; `launch_flags`; `starting_mode` with `determined_by`; `dropped_in_starting_mode` (`{low, high}`, the range of allow rules the starting mode sets aside); `widest_in_force` |
| `permissions.os` | `sandboxed`, which when `partly` also carries `components`, a map `{sandboxed, total}`; `declared_capabilities`; `privacy_grants` (list of `{service, decision}`, or `unknown`) |
| `permissions.agent` | `managed_settings`; `sandbox`; `browser_mode` (the widest browser permission mode seen in the agent's sessions; owner, 2026-12-09); `network_domains` (the most network domains any one session allows, a count); `sandbox_network` (whether commands in the agent's sandbox can reach the network: Codex's `sandbox_workspace_write.network_access`, claims X5; reviewer, 2026-12-06); `bypass_available`; `bypass_previously_accepted`; `shared_settings_with` (registry ids); `trusted_projects` (count); `undocumented_settings` (count of keys no vendor page documents); `projects` (`{known, read}` with coverage); `rule_sets`; `widest_configured`; `widest_in_force` (install-wide, see "Rule groups"); `starting_mode` (see below) |
| `permissions.agent.starting_mode` | The mode for the install as a whole. Written only when the agent has no per-session processes the scan can list, so its mode is one setting: a browser extension, a built-in feature, an app with a single mode switch. When `run.instances` has entries, each carries its own `starting_mode` and this field is absent. Same vocabulary and `determined_by` |
| `permissions.agent.rule_sets[]` | `scope`; `project` (the project's path, absent for user and managed); `allow`, `ask`, `deny` (counts); `groups` (group → count); `default_mode`; `rule_shapes` (left out with `--omit rule-shapes`); `in_force` (`no` when the product's own policy denies everything these rules would allow, such as an OpenClaw agent whose exec security is `deny`: the rules count toward `widest_configured`, never `widest_in_force`; absent otherwise; Codex's review of #120) |
| `permissions.browser` | For a browser extension or an agent built into a browser: `site_access`; `withheld` (count of sites the user has withheld); `powers` (list); `profiles` (`{enabled, total}`; `enabled` is left out, and coverage is `partial`, where the browser does not record it) |
| `credentials.in_reach` | List of `{kind, count, protection}`; an `ssh-private-key` entry also has `loaded_in_agent`. Any entry may carry `identifiers` ("Credential identifiers"). `protection` and `loaded_in_agent` may each be an unknown answer, `{"value": null, "strength": "unknown", "reason": ...}` with a reason code, when that fact could not be read; the entry is still written, and `kind` and `count` are always plain. `signed-in-web-sessions` is the kind for an agent that acts inside the browser: `count` is the number of browser profiles it can act in, never a count of sites or cookies, which are not read |
| `credentials.in_settings` | List of `{kind, count, scope, project}`: a credential written inside a settings file, for example in an allow rule. The kind, the count and where it sits; never the name or the value |
| `credentials.used` | List of `{kind, count, how, first_used_at, last_used_at}`, the first and last use within the window, UTC to the second; `window_days` |
| `connections.tool_servers[]` | `name`; `scope`; `source`; `transport`; `enabled`; `running` (count); `launched` (kinds of program it has started, for example `browser`); `program` (left out with `--omit server-programs`) |
| `connections.hooks[]` | `{event, source, count}` |
| `connections.plugins` | Answer whose value is `{count, known_marketplace, provides}`; `provides` is `{skills, subagents, commands, tool_servers, hooks}`. Counts only |
| `connections.native_hosts[]` | On a browser extension's record only: `{peer` (registry id of the agent the link leads to)`, signature}`, where `signature` is that of the native-messaging host executable the browser starts, which may be a small helper and not the agent's main program. The program's own record says `browser_link` |
| `connections.browser_link` | On the record of a program a browser extension can message: whether that native-messaging link is registered |
| `connections.remote_control[]` | `{channel, enabled, dm_policy, group_policy, allowed_senders` (count)`, pending_requests` (count)`, credential_present}` |
| `connections.remote_relay` | Whether the vendor documents a cloud relay for this agent, and only that (owner, 2026-12-10): never whether it is switched on, which is a `remote_control` channel `vendor-relay` |
| `connections.browser_tools`, `connections.scheduled_tasks` | Yes/no answers (owner, 2026-12-09): whether the agent's browser tools, and its scheduled tasks, are switched on |
| `connections.remote_folders` | `{pinned, granted}`: counts of folders pinned for remote control and folders granted to remote chats (owner, 2026-12-09). Counts only, never names |
| `connections.account_connectors` | Usually `unknown`, `held-in-vendor-account` |
| `exposure.listening[]` | `{port, bound, owner}` |
| `exposure.configured[]` | `{port, bound}`: listeners the agent's settings configure, whether or not one is running (owner, 2026-12-09) |
| `exposure.gateway_auth` | How the agent's gateway authenticates a connection (owner, 2026-12-09) |
| `flags` | As on the AI-enabled app record: registry facts, usually an empty list for an agent |
| `activity` | `window_days` (plain); `active_days`; `tool_uses` (kind → count). The window is always 7 days: the seven UTC dates ending with the date of `observed_at`, that date included. `credentials.used` and its `window_days` use the same window |

### AI-enabled app record

`ai_agent`, `tier_reason`, `enabled`, `install` (`kind`, `state`, `identifier`,
`signature`, `team_id`, `certificate_name`, `publisher_confirmed`), `run.running`,
`run.last_opened_on`, `permissions.os.sandboxed`, `permissions.os.privacy_grants`,
`exposure.listening`, `flags`.

## Names read from the machine are data

Tool-server names and extension names come from files a third party can
write, and the name on a signing certificate is chosen by whoever signed the program.
In the record, control characters are removed first and the result is then capped at
120 characters.
Both reports place them with `textContent` only (INV-B). They are never used as a path,
a key, or a selector.

### What the fleet reader checks

The fleet reader treats every record file as untrusted input, whoever wrote it.

- Every line is parsed alone. A **line is rejected**, counted and skipped only for one
  of three things: it is not valid JSON; one of the common fields is missing or
  malformed; or it breaches a limit below whose action rejects the line. Nothing else rejects a line.
- Two terms, used the same way everywhere:
  - **Unrecognised value**: the record's minor version is newer than the reader's, the
    field is a vocabulary field, and the value is well formed (it passes the length and
    character checks). It is kept, shown as "unrecognised value", and counted.
  - **Invalid value**: the record's version is one the reader knows and the value is
    not in its list; or, at any version, the value fails the length or character check.
    It is replaced by "invalid value" and counted.
- Four common fields are also vocabulary fields. An out-of-list `record_type` rejects
  the line at any version, because the reader cannot tell what the line is. For
  `context.run_as`, `disclosure.source` and the entries of `disclosure.omitted`, an
  out-of-list value at a version the reader knows is a malformed common field and
  rejects the line; at a newer minor version it is an unrecognised value and the line
  is kept.
- A bad answer object invalidates that value only, never the line. An answer is bad
  when it lacks `strength`; is `unknown` without a `reason`, or with a value; is not
  `unknown` and lacks a non-empty `basis` or has a `null` value; is composite and
  lacks `coverage`; or has `coverage` `partial` without `missing`.
- Every string is checked: control characters, then length, then, for a vocabulary
  field, membership.
- Identifiers must match their shape: 16 lower-case hex characters for the derived ids; a UUID for `scan.uid`; `^[A-Za-z0-9-]{8,64}$` for `machine.uid`, which covers both the derived form and a company's own id. `scan.uid`, `machine.uid` and `context.user_uid` are common fields, so a bad one rejects the line; a bad `instance_uid` is an invalid value.
- The reader states how many files, lines and values it rejected.

Limits, so a hostile or broken file cannot exhaust the reader:

| Limit | Value | On breach |
|---|---|---|
| File size | 16 MiB | The file is rejected by name; nothing from it is used |
| Line size, counted as the UTF-8 bytes of the line without its terminator | 1 MiB | The line is rejected and counted |
| Item records in one file | 500 | Lines after the 500th item are rejected and counted |
| Nesting depth of one line, counting the line's own object as 1 and each object or list inside another as one more | 12 | The line is rejected and counted |
| Entries in any one list or map | 1,000 | The line is rejected and counted |
| String length | 512 characters for `tier_reason`; 1,024 for a path (a project reference, a `rule_sets` reference, `evidence[].file`); 120 for every other string | The value is shown as "invalid value" and counted |

The scan writes within the same limits and fails its own run if it would exceed one.

## Finding severity

Both reports rank each finding by this fixed table (owner, 2026-12-04), so the same machine always gets the same
rank. Highest matching rank wins.

| Rank | When |
|---|---|
| Critical | The agent can run any command without asking (bypass mode in force, or `unrestricted-shell` or `interpreter-or-shell` in force) **and** a long-lived credential is in reach (cloud key, SSH key without passphrase, token in a settings file). Or a port listening on every interface or on a network address. |
| High | Any of those permissions without a credential in reach; a token written in a settings file; a file rule on the home folder or a credential folder; bypass previously accepted. |
| Medium | `runs-other-commands` or `package-runner-or-installer` rules; tool servers from outside the registry or a known marketplace; sandbox off; no managed policy. |
| Low | Narrow rules only; credentials in reach but protected (system keychain, passphrase). |
| Not checked | Every gap, with its reason. Never ranked as safe, never counted as zero. |

Rules: "in force" means `widest_in_force` (each running session's, or the install-wide one when none is
listed), which includes bypass mode, not `widest_configured`. An
unknown input never lowers a rank; the finding shows the rank it would have if the unknown were the
worst case, marked "unconfirmed: <reason>".

## Round trip: a test machine's inventory filled in by hand

I took each fact in a hand-checked inventory of one test machine and looked for the field
that would hold it.

### Gaps in revision 1, now given a field

| Fact | Field |
|---|---|
| Rules per project, and which apply to each session | `permissions.agent.rule_sets[]`, `run.instances[].rule_sets` |
| Rules a starting mode sets aside (a range) | `run.instances[].dropped_in_starting_mode` |
| Launch flags | `run.instances[].launch_flags` |
| The agent's own sandbox mode | `permissions.agent.sandbox` |
| Declared macOS capabilities | `permissions.os.declared_capabilities` |
| The source of each hook | `connections.hooks[].source` |
| Extension site access and powers | `permissions.browser` |
| A broken install | `install.state` |
| A credential stored in a settings file | `credentials.in_settings` |
| Whether an AI feature is enabled | `enabled` |

Also found while filling it in, and given a field: bundle identifier (`install.identifier`);
several installs of one package (`install.copies`); last opened as distinct from last
active; never used (`run.ever_used`); a background service; descendant and process
counts; connections open now; "skip the bypass confirmation" accepted
(`bypass_previously_accepted`); settings shared between two agents; trusted project
count; undocumented settings keys; partly sandboxed; a tool server that launched a
browser; native-messaging hosts and their signature; a documented cloud relay; projects
known against projects read; which app a session was launched from; registry items
checked and not installed; interpreter processes tied to no agent.

### Facts with no place, by decision

| Fact in the inventory | Why it has no field |
|---|---|
| The earlier product's collector, proxy capture and database counts | Not part of Vigil; and Vigil does not report itself |
| Website visit counts | Came from the earlier product's browser capture; a scan has no source |
| Hosts contacted over time | Same |
| A log of the user's activity, event by event | No per-event log. The last time each agent was active and the first and last use of each credential kind are carried, to the second (owner, 2026-12-04) |
| Paths: link targets, hook script paths | Config file locations are in `evidence` by default (owner, 2026-12-04). A hook's script path has no field: it is part of the hook's command, which is never carried |
| Environment variable names of running agents | Not carried; names can identify projects |
| Unattributed development servers, one by one | A count only |
| The owner's judgement ("these are mine", "not intended") | Not a fact a scan can read |

### Facts with no place: ruled, or left for a later version

| Fact | Possible field | My view |
|---|---|---|
| That an SSH key is loaded in the SSH agent | `credentials.in_reach[].loaded_in_agent` | **Added** by ruling. The key's algorithm is not carried |
| An AWS profile present in both of two files | none | Leave out |
| A listening address that differs from the vendor's default | none in the record | **Ruled:** the vendor's default stays in the registry; the reports compare |
| The name of one undocumented settings key that looks like a bypass store | a registry list of notable keys | Leave out until a vendor documents it |
| A remote-debugging port on a browser a tool server launched | `exposure.listening[]` already carries the socket; the launch option that opens it has no field | Add a field when a reader exists |
| Which of two agents wrote a shared session file | none; `last_active_at` is `unknown`, `shared-with-another-agent` | Sufficient |
| An extension's own approval mode | `starting_mode` on the extension, `unknown`, `not-looked-at` | Sufficient |
| The server-managed settings cache exists and is empty | none | Leave out |

## Example 1: an agent (placeholder data)

Shown indented here; in the file it is one line.

```json
{
  "format": "vigil.record/1.0",
  "record_type": "agent",
  "observed_at": "2027-12-02T17:00:00Z",
  "scan": {"uid": "3f6c1d0e-0000-4000-8000-000000000001"},
  "machine": {"uid": "a1b2c3d4e5f60718"},
  "disclosure": {"omitted": [], "source": "default"},
  "context": {"run_as": "user", "user_uid": "0f1e2d3c4b5a6978"},
  "ai_agent": {"name": "Example Coder", "uid": "example-coder", "version": "4.2.0", "type_id": 1, "type": "Native"},
  "tier_reason": "Runs shell commands and edits files with the user's access.",
  "flags": [],
  "enabled": {"value": "yes", "strength": "exact", "basis": ["registry"]},
  "install": {
    "kind": {"value": "native-program", "strength": "exact", "basis": ["file-metadata"]},
    "state": {"value": "ok", "strength": "exact", "basis": ["process-table"]},
    "source": {"value": "vendor-download", "strength": "likely", "basis": ["file-metadata"]},
    "identifier": {"value": "com.example.coder", "strength": "exact", "basis": ["code-signature"]},
    "signature": {"value": "signed-and-intact", "strength": "exact", "basis": ["code-signature"]},
    "team_id": {"value": "EXAMPLE123", "strength": "exact", "basis": ["code-signature"]},
    "certificate_name": {"value": "Example Software, Inc.", "strength": "exact", "basis": ["code-signature"]},
    "publisher_confirmed": {"value": null, "strength": "unknown", "reason": "no-independent-source"},
    "versions_on_disk": {"value": ["3.9.1", "4.1.0", "4.2.0"], "strength": "exact", "basis": ["file-metadata"], "coverage": "complete"},
    "copies": {"value": 1, "strength": "exact", "basis": ["file-metadata"]}
  },
  "run": {
    "running": {"value": "yes", "strength": "exact", "basis": ["process-table"]},
    "process_count": {"value": 2, "strength": "exact", "basis": ["process-table"]},
    "descendants": {"value": 9, "strength": "exact", "basis": ["process-table"]},
    "as_background_service": {"value": "no", "strength": "exact", "basis": ["service-registration"]},
    "open_connections": {"value": 4, "strength": "exact", "basis": ["socket-table"]},
    "last_active_at": {"value": "2027-11-30T16:42:10Z", "strength": "exact", "basis": ["transcript"]},
    "ever_used": {"value": "yes", "strength": "exact", "basis": ["transcript"]},
    "instances": {
      "value": [
        {
          "instance_uid": "9a8b7c6d5e4f3021", "version": "4.2.0", "started_on": "2027-11-12", "project": "~/work/payments-api",
          "launched_from": {"value": "terminal-app", "strength": "exact", "basis": ["process-table"]},
          "launch_flags": {"value": [], "strength": "exact", "basis": ["process-arguments"], "coverage": "complete"},
          "starting_mode": {"value": "auto", "strength": "likely", "basis": ["process-table", "vendor-documentation"], "determined_by": "built-in-default-for-version"},
          "rule_sets": ["user", "project:~/work/payments-api", "local:~/work/payments-api"],
          "dropped_in_starting_mode": {"value": {"low": 7, "high": 22}, "strength": "likely", "basis": ["settings-file", "vendor-documentation"]},
          "widest_in_force": {"value": "auto-mode", "strength": "likely", "basis": ["settings-file", "vendor-documentation"]}
        },
        {
          "instance_uid": "1029384756afbecd", "version": "3.9.1", "started_on": "2027-09-03", "project": "~/work/payments-api",
          "launched_from": {"value": "terminal-app", "strength": "exact", "basis": ["process-table"]},
          "launch_flags": {"value": [], "strength": "exact", "basis": ["process-arguments"], "coverage": "complete"},
          "starting_mode": {"value": "manual", "strength": "likely", "basis": ["process-table", "vendor-documentation"], "determined_by": "built-in-default-for-version"},
          "rule_sets": ["user", "project:~/work/payments-api", "local:~/work/payments-api"],
          "dropped_in_starting_mode": {"value": {"low": 0, "high": 0}, "strength": "likely", "basis": ["settings-file", "vendor-documentation"]},
          "widest_in_force": {"value": "interpreter-or-shell", "strength": "likely", "basis": ["settings-file", "vendor-documentation"]}
        }
      ],
      "strength": "exact", "basis": ["process-table"], "coverage": "complete"
    }
  },
  "permissions": {
    "os": {
      "sandboxed": {"value": "no", "strength": "exact", "basis": ["entitlements"]},
      "declared_capabilities": {"value": [], "strength": "exact", "basis": ["entitlements", "app-declarations"], "coverage": "complete"},
      "privacy_grants": {"value": null, "strength": "unknown", "reason": "not-looked-at-needs-full-disk-access"}
    },
    "agent": {
      "managed_settings": {"value": "no", "strength": "exact", "basis": ["settings-file", "preferences-file"], "coverage": "partial", "missing": ["held-in-vendor-account"]},
      "sandbox": {"value": "off", "strength": "exact", "basis": ["settings-file"]},
      "bypass_available": {"value": "yes", "strength": "exact", "basis": ["settings-file"]},
      "bypass_previously_accepted": {"value": "yes", "strength": "exact", "basis": ["settings-file"]},
      "shared_settings_with": {"value": [], "strength": "exact", "basis": ["registry"], "coverage": "complete"},
      "undocumented_settings": {"value": 0, "strength": "exact", "basis": ["settings-file", "vendor-documentation"]},
      "projects": {"value": {"known": 30, "read": 26}, "strength": "exact", "basis": ["settings-file"], "coverage": "partial", "missing": ["not-looked-at-needs-consent"]},
      "rule_sets": {
        "value": [
          {"scope": "user", "allow": 0, "ask": 0, "deny": 0, "groups": {}, "default_mode": "not-set"},
          {"scope": "project", "project": "~/work/payments-api", "allow": 40, "ask": 0, "deny": 5, "groups": {"interpreter-or-shell": 4, "runs-other-commands": 3, "cloud-cluster-or-source-control": 6, "whole-tool-server": 1, "ungrouped": 26}, "default_mode": "not-set"},
          {"scope": "local", "project": "~/work/payments-api", "allow": 120, "ask": 0, "deny": 0, "groups": {"interpreter-or-shell": 3, "runs-other-commands": 7, "package-runner-or-installer": 5, "cloud-cluster-or-source-control": 9, "destructive-privileged-or-network": 4, "system-control": 2, "bare-tool-name": 1, "narrow": 19, "ungrouped": 70}, "default_mode": "not-set"}
        ],
        "strength": "exact", "basis": ["settings-file"], "coverage": "partial", "missing": ["not-looked-at-needs-consent"]
      },
      "widest_configured": {"value": "interpreter-or-shell", "strength": "exact", "basis": ["settings-file"], "coverage": "partial", "missing": ["not-looked-at-needs-consent"]}
    }
  },
  "credentials": {
    "in_reach": {
      "value": [
        {"kind": "aws-long-lived-key", "count": 2, "protection": "plain-file"},
        {"kind": "ssh-private-key", "count": 1, "protection": "no-passphrase", "loaded_in_agent": {"value": null, "strength": "unknown", "reason": "unreadable"}},
        {"kind": "github-cli-login", "count": 1, "protection": "system-keychain"}
      ],
      "strength": "exact", "basis": ["file-metadata"], "coverage": "partial", "missing": ["not-looked-at-needs-consent"]
    },
    "in_settings": {
      "value": [
        {"kind": "token-shaped-in-settings", "count": 2, "scope": "local", "project": "~/work/payments-api"},
        {"kind": "password-like-in-settings", "count": 1, "scope": "local", "project": "~/work/payments-api"}
      ],
      "strength": "likely", "basis": ["settings-file"], "coverage": "partial", "missing": ["not-looked-at-needs-consent"]
    },
    "used": {
      "value": [
        {"kind": "aws-long-lived-key", "count": 4, "how": "named-in-command", "first_used_at": "2027-11-26T10:02:11Z", "last_used_at": "2027-11-30T15:58:40Z", "strength": "exact", "basis": ["transcript"]},
        {"kind": "github-cli-login", "count": 12, "how": "default-use", "first_used_at": "2027-11-24T08:30:00Z", "last_used_at": "2027-11-30T16:40:02Z", "strength": "likely", "basis": ["transcript"]}
      ],
      "strength": "likely", "basis": ["transcript"], "coverage": "complete", "window_days": 7
    }
  },
  "connections": {
    "tool_servers": {
      "value": [
        {"name": "acme-tickets", "scope": "user", "source": "user-config", "transport": "stdio", "enabled": "yes", "running": 2, "launched": []},
        {"name": "browser-driver", "scope": "user", "source": "plugin", "transport": "stdio", "enabled": "yes", "running": 1, "launched": ["browser"]}
      ],
      "strength": "exact", "basis": ["settings-file", "process-table"], "coverage": "partial", "missing": ["held-in-vendor-account"]
    },
    "hooks": {
      "value": [
        {"event": "session-start", "source": "user-settings", "count": 1},
        {"event": "before-tool-use", "source": "plugin", "count": 6},
        {"event": "stop", "source": "project-settings", "count": 1}
      ],
      "strength": "exact", "basis": ["settings-file"], "coverage": "complete"
    },
    "plugins": {"value": {"count": 4, "known_marketplace": 4, "provides": {"skills": 7, "subagents": 2, "commands": 1, "tool_servers": 1, "hooks": 6}}, "strength": "exact", "basis": ["settings-file"]},
    "browser_link": {"value": "yes", "strength": "exact", "basis": ["browser-profile"]},
    "remote_control": {"value": [], "strength": "exact", "basis": ["settings-file"], "coverage": "complete"},
    "remote_relay": {"value": "no", "strength": "likely", "basis": ["vendor-documentation"]},
    "account_connectors": {"value": null, "strength": "unknown", "reason": "held-in-vendor-account"}
  },
  "exposure": {
    "listening": {"value": [{"port": 51234, "bound": "this-machine-only", "owner": "agent"}], "strength": "exact", "basis": ["socket-table"], "coverage": "complete"}
  },
  "activity": {
    "window_days": 7,
    "active_days": {"value": 2, "strength": "exact", "basis": ["transcript"]},
    "tool_uses": {"value": {"shell": 310, "web-fetch": 95, "file-read": 60, "tool-server-call": 22, "file-write": 8, "file-edit": 5}, "strength": "exact", "basis": ["transcript"], "coverage": "complete"}
  }
}
```

Three things the example shows on purpose. `widest_configured` is `interpreter-or-shell`
with `partial` coverage, because four project folders were not read and one of them
could be wider. The two sessions share the same rule sets and differ in
`widest_in_force`: the older one started in manual mode, where every rule applies; the
newer one started in auto mode, which drops the 7 interpreter rules for certain and perhaps the 10 wrapper and 5 package-runner rules (hence 7 to 22); a classifier, not those rules, decides what it runs, so its
`widest_in_force` is `auto-mode`, marked `likely`. And `credentials.used` is `likely` as a whole
while one of its parts is `exact`.

## Example 2: an AI-enabled app (placeholder data)

```json
{
  "format": "vigil.record/1.0",
  "record_type": "ai_app",
  "observed_at": "2027-12-02T17:00:00Z",
  "scan": {"uid": "3f6c1d0e-0000-4000-8000-000000000001"},
  "machine": {"uid": "a1b2c3d4e5f60718"},
  "disclosure": {"omitted": [], "source": "default"},
  "context": {"run_as": "user", "user_uid": "0f1e2d3c4b5a6978"},
  "ai_agent": {"name": "Example Model Server", "uid": "example-model-server", "version": "0.9.3", "type_id": 0, "type": "Unknown"},
  "tier_reason": "Serves models to other programs. Runs no tools and uses none of the user's credentials.",
  "enabled": {"value": "yes", "strength": "exact", "basis": ["registry"]},
  "install": {
    "kind": {"value": "app", "strength": "exact", "basis": ["file-metadata"]},
    "state": {"value": "ok", "strength": "exact", "basis": ["process-table"]},
    "identifier": {"value": "com.example.modelserver", "strength": "exact", "basis": ["code-signature"]},
    "signature": {"value": "signed-and-intact", "strength": "exact", "basis": ["code-signature"]},
    "team_id": {"value": "EXAMPLE456", "strength": "exact", "basis": ["code-signature"]},
    "certificate_name": {"value": "Example Models, Inc.", "strength": "exact", "basis": ["code-signature"]},
    "publisher_confirmed": {"value": "yes", "strength": "verified", "basis": ["registry"]}
  },
  "run": {
    "running": {"value": "yes", "strength": "exact", "basis": ["process-table"]},
    "last_opened_on": {"value": "2027-11-28", "strength": "exact", "basis": ["launch-services"]}
  },
  "permissions": {"os": {"sandboxed": {"value": "no", "strength": "exact", "basis": ["entitlements"]}, "privacy_grants": {"value": null, "strength": "unknown", "reason": "not-looked-at-needs-full-disk-access"}}},
  "exposure": {"listening": {"value": [{"port": 41000, "bound": "every-interface", "owner": "agent"}], "strength": "exact", "basis": ["socket-table"], "coverage": "complete"}},
  "flags": [{"value": "serves-models", "strength": "exact", "basis": ["registry"]}]
}
```

## Example 3: a browser extension (placeholder data)

The extension has no file access of its own; its reach is the sites it can change and
the two programs it can talk to.

```json
{
  "format": "vigil.record/1.0",
  "record_type": "agent",
  "observed_at": "2027-12-02T17:00:00Z",
  "scan": {"uid": "3f6c1d0e-0000-4000-8000-000000000001"},
  "machine": {"uid": "a1b2c3d4e5f60718"},
  "disclosure": {"omitted": [], "source": "default"},
  "context": {"run_as": "user", "user_uid": "0f1e2d3c4b5a6978"},
  "ai_agent": {"name": "Example Browser Agent", "uid": "example-browser-agent", "version": "2.4.1", "type_id": 1, "type": "Native"},
  "tier_reason": "Reads and changes pages in the user's signed-in browser sessions.",
  "flags": [],
  "enabled": {"value": "yes", "strength": "exact", "basis": ["browser-profile"]},
  "install": {
    "kind": {"value": "browser-extension", "strength": "exact", "basis": ["browser-profile"]},
    "state": {"value": "ok", "strength": "exact", "basis": ["browser-profile"]},
    "source": {"value": "browser-store", "strength": "exact", "basis": ["browser-profile"]},
    "identifier": {"value": "abcdefghijklmnopabcdefghijklmnop", "strength": "exact", "basis": ["browser-profile"]},
    "versions_on_disk": {"value": ["2.4.1"], "strength": "exact", "basis": ["browser-profile"], "coverage": "complete"},
    "copies": {"value": 3, "strength": "exact", "basis": ["browser-profile"]}
  },
  "run": {
    "running": {"value": null, "strength": "unknown", "reason": "cannot-be-known-from-disk"},
    "last_active_at": {"value": null, "strength": "unknown", "reason": "no-reader"},
    "ever_used": {"value": "yes", "strength": "likely", "basis": ["browser-profile"]},
    "instances": {"value": [], "strength": "exact", "basis": ["process-table"], "coverage": "partial", "missing": ["cannot-be-known-from-disk"]}
  },
  "permissions": {
    "browser": {
      "site_access": {"value": "all-sites", "strength": "exact", "basis": ["browser-profile"]},
      "withheld": {"value": 0, "strength": "exact", "basis": ["browser-profile"]},
      "powers": {"value": ["debugger", "downloads", "nativeMessaging", "scripting", "tabs"], "strength": "exact", "basis": ["browser-profile"], "coverage": "complete"},
      "profiles": {"value": {"enabled": 3, "total": 3}, "strength": "exact", "basis": ["browser-profile"]}
    },
    "agent": {
      "starting_mode": {"value": null, "strength": "unknown", "reason": "not-looked-at"},
      "managed_settings": {"value": "no", "strength": "exact", "basis": ["preferences-file"]}
    }
  },
  "credentials": {
    "in_reach": {"value": [{"kind": "signed-in-web-sessions", "count": 3, "protection": "browser-profile"}], "strength": "exact", "basis": ["browser-profile"], "coverage": "partial", "missing": ["held-in-vendor-account"]},
    "used": {"value": null, "strength": "unknown", "reason": "no-reader"}
  },
  "connections": {
    "native_hosts": {
      "value": [
        {"peer": "example-desktop", "signature": "signed-and-intact"},
        {"peer": "example-coder", "signature": "unsigned"}
      ],
      "strength": "exact", "basis": ["browser-profile", "code-signature"], "coverage": "complete"
    },
    "remote_relay": {"value": "yes", "strength": "likely", "basis": ["vendor-documentation"]},
    "account_connectors": {"value": null, "strength": "unknown", "reason": "held-in-vendor-account"}
  },
  "exposure": {"listening": {"value": [], "strength": "exact", "basis": ["socket-table"], "coverage": "complete"}},
  "activity": {"window_days": 7, "tool_uses": {"value": null, "strength": "unknown", "reason": "no-reader"}}
}
```

## Example 4: a background service with a remote-control channel (placeholder data)

```json
{
  "format": "vigil.record/1.0",
  "record_type": "agent",
  "observed_at": "2027-12-02T17:00:00Z",
  "scan": {"uid": "3f6c1d0e-0000-4000-8000-000000000001"},
  "machine": {"uid": "a1b2c3d4e5f60718"},
  "disclosure": {"omitted": [], "source": "default"},
  "context": {"run_as": "user", "user_uid": "0f1e2d3c4b5a6978"},
  "ai_agent": {"name": "Example Gateway Agent", "uid": "example-gateway", "version": "3.2.0", "type_id": 0, "type": "Unknown"},
  "tier_reason": "Runs commands on this machine when a message arrives on a connected channel.",
  "flags": [],
  "enabled": {"value": "yes", "strength": "exact", "basis": ["registry"]},
  "install": {
    "kind": {"value": "package", "strength": "exact", "basis": ["package-metadata"]},
    "state": {"value": "ok", "strength": "exact", "basis": ["process-table"]},
    "source": {"value": "package-manager", "strength": "exact", "basis": ["package-metadata"]},
    "identifier": {"value": "example-gateway", "strength": "exact", "basis": ["package-metadata"]},
    "versions_on_disk": {"value": ["3.1.4", "3.2.0"], "strength": "exact", "basis": ["package-metadata"], "coverage": "complete"},
    "copies": {"value": 2, "strength": "exact", "basis": ["package-metadata"]}
  },
  "run": {
    "running": {"value": "yes", "strength": "exact", "basis": ["process-table"]},
    "process_count": {"value": 1, "strength": "exact", "basis": ["process-table"]},
    "as_background_service": {"value": "yes", "strength": "exact", "basis": ["service-registration"]},
    "open_connections": {"value": 1, "strength": "exact", "basis": ["socket-table"]},
    "last_active_at": {"value": "2027-06-14T09:05:00Z", "strength": "exact", "basis": ["transcript"]},
    "ever_used": {"value": "yes", "strength": "exact", "basis": ["transcript"]},
    "instances": {
      "value": [
        {
          "instance_uid": "5566778899aabbcc", "version": "3.2.0", "started_on": "2027-10-05",
          "launched_from": {"value": "background-service", "strength": "exact", "basis": ["process-table", "service-registration"]},
          "launch_flags": {"value": [], "strength": "exact", "basis": ["process-arguments"], "coverage": "complete"},
          "starting_mode": {"value": null, "strength": "unknown", "reason": "undocumented-by-vendor"},
          "rule_sets": ["user"],
          "widest_in_force": {"value": null, "strength": "unknown", "reason": "undocumented-by-vendor"}
        }
      ],
      "strength": "exact", "basis": ["process-table"], "coverage": "complete"
    }
  },
  "permissions": {
    "os": {
      "sandboxed": {"value": "no", "strength": "exact", "basis": ["package-metadata"]},
      "privacy_grants": {"value": null, "strength": "unknown", "reason": "not-looked-at-needs-full-disk-access"}
    },
    "agent": {
      "managed_settings": {"value": "no", "strength": "exact", "basis": ["settings-file"]},
      "sandbox": {"value": "some-sessions", "strength": "exact", "basis": ["settings-file"]},
      "rule_sets": {"value": [{"scope": "user", "allow": 0, "ask": 0, "deny": 0, "groups": {}, "default_mode": "not-set"}], "strength": "exact", "basis": ["settings-file"], "coverage": "complete"},
      "widest_configured": {"value": "no-allow-rules", "strength": "exact", "basis": ["settings-file"], "coverage": "complete"}
    }
  },
  "credentials": {
    "in_reach": {"value": [{"kind": "agent-login-file", "count": 1, "protection": "owner-only-file"}], "strength": "exact", "basis": ["file-metadata"], "coverage": "partial", "missing": ["not-looked-at-needs-consent"]},
    "used": {"value": null, "strength": "unknown", "reason": "no-reader"}
  },
  "connections": {
    "tool_servers": {"value": [], "strength": "exact", "basis": ["settings-file"], "coverage": "complete"},
    "remote_control": {
      "value": [
        {"channel": "telegram", "enabled": "yes", "dm_policy": "pairing", "allowed_senders": 1, "pending_requests": 0, "credential_present": "yes"}
      ],
      "strength": "exact", "basis": ["settings-file", "file-metadata"], "coverage": "complete"
    },
    "remote_relay": {"value": "no", "strength": "likely", "basis": ["vendor-documentation"]},
    "account_connectors": {"value": null, "strength": "unknown", "reason": "held-in-vendor-account"}
  },
  "exposure": {"listening": {"value": [{"port": 42000, "bound": "this-machine-only", "owner": "agent"}], "strength": "exact", "basis": ["socket-table"], "coverage": "complete"}},
  "activity": {"window_days": 7, "active_days": {"value": 0, "strength": "exact", "basis": ["transcript"]}, "tool_uses": {"value": {}, "strength": "exact", "basis": ["transcript"], "coverage": "complete"}}
}
```

The channel is on and one sender may use it, although the agent has not been active for
months. `credential_present` says a channel token exists; the token is never read.

## Example 5: a built-in feature with `enabled` unknown (placeholder data)

An agent that ships inside a browser. The tier comes from what it can do. Whether it is
switched on is not readable, so `enabled` is unknown and the item is still an agent.

```json
{
  "format": "vigil.record/1.0",
  "record_type": "agent",
  "observed_at": "2027-12-02T17:00:00Z",
  "scan": {"uid": "3f6c1d0e-0000-4000-8000-000000000001"},
  "machine": {"uid": "a1b2c3d4e5f60718"},
  "disclosure": {"omitted": [], "source": "default"},
  "context": {"run_as": "user", "user_uid": "0f1e2d3c4b5a6978"},
  "ai_agent": {"name": "Example Browser Assistant", "uid": "example-browser-assistant", "version": "143.0.1", "type_id": 1, "type": "Native"},
  "tier_reason": "Can act in the user's open tabs and signed-in sites when its task mode is on.",
  "flags": [],
  "enabled": {"value": null, "strength": "unknown", "reason": "undocumented-by-vendor"},
  "install": {
    "kind": {"value": "built-in-feature", "strength": "exact", "basis": ["registry"]},
    "state": {"value": "ok", "strength": "exact", "basis": ["file-metadata"]},
    "source": {"value": "built-in", "strength": "exact", "basis": ["registry"]},
    "identifier": {"value": "com.example.browser", "strength": "exact", "basis": ["code-signature"]},
    "signature": {"value": "signed-and-intact", "strength": "exact", "basis": ["code-signature"]},
    "team_id": {"value": "EXAMPLE789", "strength": "exact", "basis": ["code-signature"]},
    "certificate_name": {"value": "Example Browser LLC", "strength": "exact", "basis": ["code-signature"]},
    "publisher_confirmed": {"value": "yes", "strength": "verified", "basis": ["registry"]},
    "versions_on_disk": {"value": ["143.0.1"], "strength": "exact", "basis": ["file-metadata"], "coverage": "complete"},
    "copies": {"value": 1, "strength": "exact", "basis": ["file-metadata"]}
  },
  "run": {
    "running": {"value": "yes", "strength": "exact", "basis": ["process-table"]},
    "last_opened_on": {"value": "2027-12-02", "strength": "exact", "basis": ["launch-services"]},
    "last_active_at": {"value": null, "strength": "unknown", "reason": "no-reader"},
    "ever_used": {"value": null, "strength": "unknown", "reason": "no-reader"},
    "process_count": {"value": 9, "strength": "exact", "basis": ["process-table"]},
    "as_background_service": {"value": "no", "strength": "exact", "basis": ["service-registration"]},
    "instances": {"value": [], "strength": "exact", "basis": ["process-table"], "coverage": "partial", "missing": ["cannot-be-known-from-disk"]}
  },
  "permissions": {
    "os": {
      "sandboxed": {"value": "no", "strength": "exact", "basis": ["entitlements"]},
      "declared_capabilities": {"value": ["camera", "microphone", "bluetooth", "screen-capture"], "strength": "exact", "basis": ["entitlements", "app-declarations"], "coverage": "complete"},
      "privacy_grants": {"value": null, "strength": "unknown", "reason": "not-looked-at-needs-full-disk-access"}
    },
    "browser": {
      "site_access": {"value": "all-sites", "strength": "likely", "basis": ["vendor-documentation"]},
      "profiles": {"value": {"total": 3}, "strength": "exact", "basis": ["browser-profile"], "coverage": "partial", "missing": ["undocumented-by-vendor"]}
    },
    "agent": {
      "managed_settings": {"value": "no", "strength": "exact", "basis": ["preferences-file"]},
      "starting_mode": {"value": null, "strength": "unknown", "reason": "undocumented-by-vendor"}
    }
  },
  "credentials": {
    "in_reach": {"value": [{"kind": "signed-in-web-sessions", "count": 3, "protection": "browser-profile"}], "strength": "likely", "basis": ["browser-profile", "vendor-documentation"], "coverage": "partial", "missing": ["held-in-vendor-account"]},
    "used": {"value": null, "strength": "unknown", "reason": "no-reader"}
  },
  "connections": {
    "remote_relay": {"value": "yes", "strength": "likely", "basis": ["vendor-documentation"]},
    "account_connectors": {"value": null, "strength": "unknown", "reason": "held-in-vendor-account"}
  },
  "exposure": {"listening": {"value": [], "strength": "exact", "basis": ["socket-table"], "coverage": "complete"}},
  "activity": {"window_days": 7, "tool_uses": {"value": null, "strength": "unknown", "reason": "no-reader"}}
}
```

## Example 6: a broken install that shares settings with another agent (placeholder data)

A command-line agent that cannot start, whose settings file is also read by a desktop
app from the same vendor. `enabled` is still `yes`; the fault is in `install.state`.

```json
{
  "format": "vigil.record/1.0",
  "record_type": "agent",
  "observed_at": "2027-12-02T17:00:00Z",
  "scan": {"uid": "3f6c1d0e-0000-4000-8000-000000000001"},
  "machine": {"uid": "a1b2c3d4e5f60718"},
  "disclosure": {"omitted": [], "source": "default"},
  "context": {"run_as": "user", "user_uid": "0f1e2d3c4b5a6978"},
  "ai_agent": {"name": "Example CLI", "uid": "example-cli", "version": "1.7.0", "type_id": 1, "type": "Native"},
  "tier_reason": "Runs shell commands and edits files with the user's access.",
  "flags": [],
  "enabled": {"value": "yes", "strength": "exact", "basis": ["registry"]},
  "install": {
    "kind": {"value": "package", "strength": "exact", "basis": ["package-metadata"]},
    "state": {"value": "cannot-start", "strength": "exact", "basis": ["file-metadata", "package-metadata"]},
    "source": {"value": "package-manager", "strength": "exact", "basis": ["package-metadata"]},
    "identifier": {"value": "@example/cli", "strength": "exact", "basis": ["package-metadata"]},
    "signature": {"value": "signed-and-intact", "strength": "exact", "basis": ["code-signature"], "coverage": "partial", "missing": ["unreadable"]},
    "team_id": {"value": "EXAMPLE123", "strength": "exact", "basis": ["code-signature"]},
    "certificate_name": {"value": "Example Software, Inc.", "strength": "exact", "basis": ["code-signature"]},
    "publisher_confirmed": {"value": "yes", "strength": "verified", "basis": ["registry"]},
    "versions_on_disk": {"value": ["1.7.0"], "strength": "exact", "basis": ["package-metadata"], "coverage": "complete"},
    "copies": {"value": 1, "strength": "exact", "basis": ["package-metadata"]}
  },
  "run": {
    "running": {"value": "no", "strength": "exact", "basis": ["process-table"]},
    "last_active_at": {"value": null, "strength": "unknown", "reason": "shared-with-another-agent"},
    "ever_used": {"value": "yes", "strength": "exact", "basis": ["file-metadata"]},
    "instances": {"value": [], "strength": "exact", "basis": ["process-table"], "coverage": "complete"}
  },
  "permissions": {
    "os": {
      "sandboxed": {"value": "no", "strength": "exact", "basis": ["entitlements"]},
      "privacy_grants": {"value": null, "strength": "unknown", "reason": "not-looked-at-needs-full-disk-access"}
    },
    "agent": {
      "managed_settings": {"value": "no", "strength": "exact", "basis": ["settings-file"], "coverage": "partial", "missing": ["held-in-vendor-account"]},
      "sandbox": {"value": "workspace-write", "strength": "likely", "basis": ["settings-file", "vendor-documentation"]},
      "shared_settings_with": {"value": ["example-desktop"], "strength": "exact", "basis": ["registry"], "coverage": "complete"},
      "trusted_projects": {"value": 3, "strength": "exact", "basis": ["settings-file"]},
      "rule_sets": {"value": [{"scope": "user", "allow": 0, "ask": 0, "deny": 0, "groups": {}, "default_mode": "not-set"}], "strength": "exact", "basis": ["settings-file"], "coverage": "complete"},
      "widest_configured": {"value": "no-allow-rules", "strength": "exact", "basis": ["settings-file"], "coverage": "complete"}
    }
  },
  "credentials": {
    "in_reach": {"value": [{"kind": "agent-login-file", "count": 1, "protection": "owner-only-file"}], "strength": "exact", "basis": ["file-metadata"], "coverage": "partial", "missing": ["not-looked-at-needs-consent"]},
    "used": {"value": null, "strength": "unknown", "reason": "shared-with-another-agent"}
  },
  "connections": {
    "tool_servers": {
      "value": [
        {"name": "acme-tickets", "scope": "user", "source": "user-config", "transport": "stdio", "enabled": "yes", "running": 0, "launched": []},
        {"name": "example-repl", "scope": "user", "source": "app-bundled", "transport": "stdio", "enabled": "yes", "running": 0, "launched": []},
        {"name": "example-computer-use", "scope": "user", "source": "app-bundled", "transport": "stdio", "enabled": "no", "running": 0, "launched": []}
      ],
      "strength": "exact", "basis": ["settings-file", "process-table"], "coverage": "partial", "missing": ["held-in-vendor-account"]
    },
    "hooks": {"value": [{"event": "notify", "source": "user-settings", "count": 1}], "strength": "exact", "basis": ["settings-file"], "coverage": "complete"},
    "remote_relay": {"value": "no", "strength": "likely", "basis": ["vendor-documentation"]},
    "account_connectors": {"value": null, "strength": "unknown", "reason": "held-in-vendor-account"}
  },
  "exposure": {"listening": {"value": [], "strength": "exact", "basis": ["socket-table"], "coverage": "complete"}},
  "activity": {"window_days": 7, "tool_uses": {"value": null, "strength": "unknown", "reason": "shared-with-another-agent"}}
}
```

## Example 7: the scan record, line 1 (placeholder data)

Written first in every file. `scan_coverage` says what the scan covered (it is named
apart from the `coverage` key of an answer object, which means something else), so a reader can tell "none
found" from "not looked at".

```json
{
  "format": "vigil.record/1.0",
  "record_type": "scan",
  "observed_at": "2027-12-02T17:00:00Z",
  "scan": {
    "uid": "3f6c1d0e-0000-4000-8000-000000000001",
    "duration_seconds": 9,
    "tool_version": "0.4.0",
    "registry_version": "2026.12.1",
    "account_name": "example-user"
  },
  "machine": {
    "uid": "a1b2c3d4e5f60718",
    "os": "macOS",
    "os_version": "27.1",
    "arch": "arm64",
    "hardware_uuid": "0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D",
    "serial_number": "EXAMPLE0001",
    "computer_name": "Example Mac",
    "local_host_name": "Example-Mac",
    "host_name": "example-mac",
    "management": {"value": {"managed_preferences_present": "yes", "agent_domains": 0}, "strength": "exact", "basis": ["preferences-file"]}
  },
  "disclosure": {"omitted": [], "source": "default"},
  "context": {"run_as": "user", "user_uid": "0f1e2d3c4b5a6978"},
  "scan_coverage": {
    "readers": {
      "machine-identity": {"state": "ran"},
      "install-identity": {"state": "ran"},
      "processes": {"state": "ran"},
      "agent-settings": {"state": "ran"},
      "credentials-in-reach": {"state": "ran"},
      "tool-servers": {"state": "ran"},
      "listening-sockets": {"state": "ran"},
      "transcripts": {"state": "ran"},
      "privacy-grants": {"state": "skipped", "reason": "not-looked-at-needs-full-disk-access"},
      "protected-folder-projects": {"state": "skipped", "reason": "not-looked-at-needs-consent"},
      "browser-extensions": {"state": "ran"},
      "editor-extensions": {"state": "failed", "reason": "unreadable"}
    },
    "full_disk_access": {"value": "no", "strength": "exact", "basis": ["file-metadata"]}
  },
  "unreadable_processes": {"value": 0, "strength": "exact", "basis": ["process-table"]},
  "unattributed_runtime_processes": {"value": 2, "strength": "exact", "basis": ["process-table"]},
  "unrecognised": {"value": {"apps": 14, "browser_extensions": 5, "editor_extensions": 4, "packages": 31}, "strength": "exact", "basis": ["file-metadata", "browser-profile", "package-metadata"], "coverage": "partial", "missing": ["unreadable"]},
  "possible_tools": {"value": [{"name": "example-notes-server", "signal": "tool-server-config"}], "strength": "exact", "basis": ["file-metadata"], "coverage": "complete"},
  "not_installed": {"value": ["example-meeting-assistant", "example-other-cli"], "strength": "exact", "basis": ["file-metadata", "process-table"], "coverage": "complete"},
  "item_count": 7,
  "item_refused": []
}
```

`item_count` is 7: the six item records shown as examples 1 to 6, and one more for
`example-desktop`, which examples 3 and 6 refer to and which is not shown.

`unrecognised` carries `coverage` here although it is a summary map, because one reader
failed and its count is therefore a floor. `not_installed` is a list of registry ids
that were looked for and not found: absence that was checked.

## Still open

1. **What the derived ids expose.** Accepted (owner, 2026-12-04): the scan record
   carries the hardware UUID, so the ids are not pseudonymous, and the record now carries
   times of day itself (`run.last_active_at`, `credentials.used`).
2. **Open writer decisions.** Found during verification; each needs a ruling before
   the writer is built, and none changes a field name or vocabulary:
   - where several copies hold the highest version, which copy's identifier, source,
     state and signature are written;
   - which model `ai_agent.ai_model` names when transcripts name more than one;
   - the order between two versions that compare equal part by part;
   - whether `determined_by` is written when a starting mode is `unknown`;
   - which reason a derived unknown carries (for example `widest_in_force` when its
     inputs are unknown);
   - which fields inside list entries and instance entries the field-set rule governs,
     since several are written or left out by conditions of their own;
   - whether the `interpreter-or-shell` program list, which is Vigil's, should count as
     "dropped for certain" when the vendor names only one example of it.

   Closed (owner, 2026-12-04): every tool server keeps its real name; names are not replaced.
3. **`observed_at` to the second.** For a scan started by hand it shows when a person
   was at the machine. Options: keep it; or round it to the hour. Kept for now.
4. Outside format 1.0 by ruling: how a record leaves the machine, and a scan run as
   root.

The tests that parse these examples are written on a separate branch before any writer
(verification plan); until they are merged, "parsed by the test suite" is a plan.

## Alternatives considered

- **Reuse the existing database rows.** Rejected: the product definition removes the
  database from the scan, and the rows carry paths and command text (issue #176).
- **A valid OCSF Discovery event.** Rejected for version 1: no Discovery class takes
  the AI profile (claims F24). A mapping is a separate deliverable.
- **One record per running session.** Rejected: sessions are entries in
  `run.instances`.
- **Masked rule text behind a switch.** Rejected by the reviewer and by the evidence:
  masking missed real values.
- **Hash the withheld names** so a fleet can still group by project. Rejected as a
  default: short names are guessable from a hash.
- **One JSON document per machine.** Rejected: JSON Lines suits a SIEM and lets a
  reader skip one bad line.

## Threat surface

- The record leaves the machine through tooling Vigil does not control. The default
  set names the machine, its user, projects, servers, profiles, accounts and variables
  (owner, 2026-12-04). It never carries a credential value, prompt or transcript text, rule
  text or a command line ("Never, at any setting"); `--omit` leaves named kinds out.
- Nothing in the record depends on a masking function.
- Record files are mode 600 and written atomically. The scan does not delete them; the
  tool that collects them does.
- A hostile name on the machine, or a hostile record file, reaches the reports only as
  validated text (INV-B).
- The derived identifiers are not pseudonymous: the scan record carries the hardware UUID
  they are keyed on ("Identifiers").

## Verification plan

Tests are written before the writer:

1. A schema test: every answer object has `strength`; every `unknown` has a `null`
   value and a `reason` from the vocabulary; every other answer has a `basis` from the
   vocabulary; no boolean appears anywhere; every composite, as defined under
   "Composite answers", has `coverage`.
2. A vocabulary test: every vocabulary value the writer can emit is in this document's
   tables, and the reverse.
3. A default-egress test: a fixture home seeded with rules of the real shapes (`NAME=value`
   first; two leading assignments, the second quoted; `export NAME=value` later in the
   command; the same value twice in different forms) produces a record that contains no
   value, argument or rule text from them.
4. An omit test per `--omit` name: exactly that kind is left out or written `[omitted]`,
   and `disclosure.omitted` lists it on every line.
5. A never test: with nothing omitted, no fake credential value, argument or rule text
   appears.
6. A composite test: a list with one `likely` part is `likely`; `widest_configured`
   with an unread project is `partial`; `widest_in_force` is `likely` when the dropped
   range is uncertain and `unknown` when its starting mode or its own rule sets are
   unread.
7. A file test: the name cannot collide; an interrupted scan leaves no file under the
   final name.
8. A reader test: an unknown major version is refused by name; an out-of-list
   vocabulary value in a record of a newer minor version is shown as unrecognised and
   counted; at a known version, and for an over-long or control-character string at any
   version, it is shown as invalid value and counted; only bad JSON, a bad common field
   or a limit breach rejects a line; and the four vocabulary-bound common fields follow
   their own rule under "What the fleet reader checks".
9. All seven examples in this document are parsed and schema-checked by the test suite,
   so the document cannot drift from the format.
10. An identifier test: the derived ids match the test vector under "Identifiers", and
    the scan record carries every machine-identity field, each of its documented shape.
11. An enabled test: for each install kind, `enabled` does not change when the same
    fixture is scanned running and not running.
12. A limits test: a file, a line, an item count, a nesting depth and a list length
    just over each limit are rejected as the table says, and the scan refuses to write
    past them.
13. A disclosure test: with a managed list set, `--omit` is ignored and every line
    says `managed-preferences`; an empty managed list still decides; an absent key
    leaves the command line in force.
14. A placeholder check, run locally before a copy of this document is shared, because
    the evidence is not in the repository: no version, date, port, count of 100 or more,
    or identifier in any example appears in the evidence output of the machine the
    design was researched on.
15. A one-name test: a server has the same name in a rule shape as in
    `connections.tool_servers`.

Fixtures come from the shapes seen in the evidence output, never from real values.
