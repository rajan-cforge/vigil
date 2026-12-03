# Migration plan

What is carried over from the earlier repository, from where exactly, and in what order.

Rules for every step:

- Each pull request is at most 400 changed lines outside `tests/` and the lock file;
  documents count. Size exceptions are not supported yet: a change over 400 lines outside
  tests is split.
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
changed when they are ported (steps 5 and 5s), before the code they test.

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
Owner: Claude.

Open research item: whether Claude Code installed through npm is still a current install
method, and if so its install path, so that the registry can anchor it.

## Step 5. The record: vocabularies, validator, reader, writer (Claude)

Track B's tests are ported in every pull request below: module `claude_monitoring.record`
becomes `vigil.record`; the document path in `tests/record/spec.py`
(`docs/design/record-format.md`) becomes `docs/record-format.md`; the rulings above are
applied. Tests and the code that makes them pass land in the same pull request, the tests
committed first (ruling of 2026-12-03). No `xfail`, no `skip`.

| PR | Content |
| --- | --- |
| 5a-1 | The vocabularies, with the Track B tests that need only the document or the vocabularies |
| 5a-2 to 5a-4 | The line validator, in three stacked pull requests (table below) |
| 5b | The file reader with its limits, with the Track B reader tests |
| 5c | The writer: identifiers, file naming, atomic write, disclosure list. It takes findings plus the machine mapping and never reads the machine |

No estimate for 5a-2 to 5c: that code does not exist yet. Each open writer decision in the
record format is ruled before the pull request that needs it.

### The line validator, in three pull requests

Approved 2026-12-03: the validator is split into three stacked pull requests, each catching
whole kinds of breach, never part of one. Each brings its rows of Track B's `MUTATIONS`
(`tests/record/mutations.py`, 54 in all) with the tests, committed first. 5a-2 also brings the
test that a line which is not one JSON object is reported; 5a-3 the composite-strength test.

| PR | Kind of breach | Breaches caught (labels in `MUTATIONS`) |
| --- | --- | --- |
| 5a-2 | Answer objects (11) | a boolean for a yes/no answer; an unknown answer with a value; an unknown answer without a reason; a null value on an answer that is not unknown; an answer without a strength; an empty basis; a path as a basis; a reason outside the vocabulary; a word standing in for unknown; a not-applicable reason; complete coverage on an answer that is not composite |
| 5a-2 | Common fields and identifiers (3) | a machine id of the wrong shape; a missing common field; an upper-case derived id |
| 5a-2 | Vocabulary values and shapes (10) | a value outside its vocabulary; a listening owner outside the vocabulary; a reader state outside the vocabulary; a registry id of the wrong shape; a version of the wrong shape; a team id of the wrong shape; a port outside its range; an ai_app that is not type 0; a rule-set reference of the wrong form; a project reference of the wrong form |
| 5a-2 | Text limits (4) | a name over the cap; a string over the cap that is not a name; a control character in a name; a time of day |
| 5a-3 | Coverage of lists and composites (6) | a list answer without coverage; activity.tool_uses without coverage; partial coverage without missing; widest_configured without coverage; a whole that is not the weakest part; a flag whose basis is not the registry |
| 5a-3 | Rule groups and starting modes (7) | widest_in_force stronger than its starting mode; permissions.agent.starting_mode beside instances; a dropped range that is not the table's; widest_configured that is not the widest group; a dropped range for a session started in bypass mode; a dropped range for a session whose starting mode is unknown; rule shapes without the include name |
| 5a-3 | Tool-server names (2) | a plugin-defined name on a server that is not a plugin's; a user-defined name on a plugin's server |
| 5a-4 | Field sets (6) | a field no table names; one field of a feature left out; an always-written agent field left out; an item record without flags; an ai_app field from a feature that does not apply to apps; partly sandboxed without component counts |
| 5a-4 | Signature fields (2) | a team id beside an unsigned signature; a signature without one of its companions |
| 5a-4 | Versions and activity window (3) | an ai_agent.version that is not the highest on disk; an activity window other than the document's; a credentials.used window other than the document's |

## Step 5s. The scan package (`vigil.scan`)

`vigil.scan` owns `write_scan`: it runs the readers on the machine mapping and hands their
findings to the writer (ruling of 2026-12-03). It may import any `vigil` package; nothing
imports it. Owner: Claude.

Track B's end-to-end tests, the ones that call `write_scan` on a fixture machine, and the
tests that check the fixture machine itself, move to `tests/scan/` with that fixture
(`homes.py`) and land with this package, not with step 5. They are 93, by file at
`3a603eb`:

- `test_activity_window.py` (4): `test_window_document_fixture_tool_uses_sit_on_the_window_edges`, `test_window_writer_observed_at_is_the_scan_start`, `test_window_writer_counts_tool_uses_on_the_seven_dates_ending_with_the_scan_date`, `test_window_writer_credentials_used_shares_the_window`
- `test_copies_and_version.py` (4): `test_version_document_fixture_copies_have_one_highest_version`, `test_copies_writer_counts_the_copies_and_lists_each_version_once`, `test_copies_writer_version_is_the_highest_by_the_part_by_part_order`, `test_copies_writer_install_fields_describe_the_copy_with_the_highest_version`
- `test_install_signature.py` (3): `test_signature_that_validates_but_fails_only_the_strict_check_is_unsealed_extras`, `test_signature_state_follows_the_check_result_and_is_exact_never_verified`, `test_signature_is_left_out_for_an_install_with_nothing_that_can_be_signed`
- `test_plan01_schema.py` (5): `test_plan01_schema_every_written_line_obeys_the_answer_rules`, `test_plan01_schema_line_one_is_the_scan_record_and_counts_the_items`, `test_plan01_schema_every_line_repeats_the_six_common_fields`, `test_plan01_schema_writer_never_emits_not_applicable`, `test_plan01_schema_every_item_record_carries_flags_as_a_list`
- `test_plan02_vocabulary.py` (1): `test_plan02_vocabulary_written_record_uses_only_document_values`
- `test_plan03_default_egress.py` (8): `test_plan03_document_fixture_has_a_rule_of_each_listed_shape`, `test_plan03_document_fixture_uses_one_value_twice_in_different_forms`, `test_plan03_document_fixture_values_are_obviously_fake_and_tell_apart`, `test_plan03_document_fixture_plants_every_seeded_string_on_disk`, `test_plan03_default_egress_record_contains_none_of_the_seeded_strings`, `test_plan03_default_egress_scan_really_read_the_seeded_rules`, `test_plan03_default_egress_names_are_replaced_by_placeholders`, `test_plan03_default_egress_disclosure_is_default_and_empty_on_every_line`
- `test_plan04_include_per_name.py` (8): `test_plan04_include_name_turns_on_exactly_its_own_kind`, `test_plan04_include_name_is_listed_by_disclosure_on_every_line`, `test_plan04_include_rule_shapes_emits_the_stated_structure_and_nothing_after_the_program`, `test_plan04_include_server_programs_emits_the_base_name_only`, `test_plan04_include_account_names_reduces_an_email_to_its_domain`, `test_plan04_include_project_paths_shows_home_as_a_tilde`, `test_plan04_include_names_are_written_sorted`, `test_plan04_include_name_outside_the_list_is_refused`
- `test_plan05_never.py` (3): `test_plan05_never_with_every_include_name_no_value_argument_or_rule_text_appears`, `test_plan05_never_with_every_include_name_the_scan_still_read_everything`, `test_plan05_never_every_string_under_reduced_shapes_is_a_bare_word`
- `test_plan06_composite.py` (9): `test_plan06_composite_every_written_list_obeys_the_part_and_coverage_rules`, `test_plan06_composite_widest_configured_is_exact_and_complete_when_every_project_was_read`, `test_plan06_composite_widest_configured_with_an_unread_project_is_partial`, `test_plan06_document_blanket_shell_variant_drops_one_rule_for_certain_and_one_perhaps`, `test_plan06_composite_widest_in_force_is_likely_when_the_dropped_range_is_uncertain`, `test_plan06_composite_widest_in_force_in_a_mode_that_drops_nothing_is_the_widest_rule_group`, `test_plan06_composite_widest_in_force_is_bypass_mode_when_started_with_the_bypass_flag`, `test_plan06_composite_widest_in_force_is_unknown_when_its_rule_sets_or_mode_are_unread`, `test_plan06_composite_install_wide_starting_mode_is_absent_when_instances_carry_their_own`
- `test_plan07_file.py` (7): `test_plan07_file_name_is_built_from_the_machine_and_scan_ids`, `test_plan07_file_names_cannot_collide_between_scans_users_or_machines`, `test_plan07_file_is_owner_only_and_leaves_no_partial_behind`, `test_plan07_file_is_complete_and_private_before_it_takes_its_final_name`, `test_plan07_file_interrupted_scan_leaves_no_file_under_the_final_name`, `test_plan07_file_scan_stops_if_its_partial_name_already_exists`, `test_plan07_file_scan_does_not_follow_a_link_planted_at_its_partial_name`
- `test_plan10_identifiers.py` (14): `test_plan10_document_bounded_search_covers_the_true_process_id_and_second`, `test_plan10_document_fixture_hardware_uuid_is_in_the_form_macos_prints`, `test_plan10_identifier_writer_reproduces_the_document_test_vector`, `test_plan10_identifier_start_time_is_rounded_down_to_the_whole_second`, `test_plan10_identifier_of_a_session_with_child_processes_is_that_of_its_main_process`, `test_plan10_identifier_dates_are_utc_dates`, `test_plan10_identifier_machine_id_option_must_match_the_documented_shape`, `test_plan10_identifier_machine_uid_is_the_hash_of_the_hardware_uuid`, `test_plan10_identifier_instance_uid_is_not_reproduced_from_anything_the_record_prints`, `test_plan10_identifier_instance_uid_is_reproduced_by_the_same_search_keyed_on_the_hardware_uuid`, `test_plan10_identifier_user_uid_is_not_reproduced_from_anything_the_record_prints`, `test_plan10_identifier_same_session_keeps_its_id_and_a_restarted_one_does_not`, `test_plan10_identifier_machine_id_option_replaces_machine_uid_but_not_the_key_of_the_derived_ids`, `test_plan10_identifier_time_of_day_of_a_session_is_withheld`
- `test_plan11_enabled.py` (4): `test_plan11_document_every_install_kind_has_a_row_in_the_plant_table`, `test_plan11_enabled_does_not_change_between_running_and_not_running`, `test_plan11_enabled_is_yes_from_the_registry_for_an_always_on_kind_whether_or_not_it_runs`, `test_plan11_enabled_is_an_answer_object_on_every_item_record`
- `test_plan12_limits.py` (3): `test_plan12_limits_scan_refuses_to_write_a_list_past_the_limit`, `test_plan12_limits_scan_writes_a_list_exactly_at_the_limit`, `test_plan12_limits_scan_caps_a_name_read_from_the_machine_and_strips_control_characters`
- `test_plan13_disclosure_source.py` (6): `test_plan13_disclosure_managed_list_overrides_the_command_line`, `test_plan13_disclosure_managed_list_is_recorded_on_every_line`, `test_plan13_disclosure_absent_managed_key_leaves_the_command_line_in_force`, `test_plan13_disclosure_present_managed_key_decides_even_when_its_list_is_empty`, `test_plan13_disclosure_source_is_one_of_the_three_documented_values`, `test_plan13_disclosure_managed_list_with_an_unknown_name_is_refused`
- `test_plan15_one_name.py` (3): `test_plan15_one_name_rule_shape_uses_the_replacement_name_connections_uses`, `test_plan15_one_name_real_name_appears_in_both_places_only_with_server_names_on`, `test_plan15_one_name_holds_with_two_servers`
- `test_registry_features.py` (8): `test_features_document_fixture_registry_uses_only_documented_keys_and_shapes`, `test_features_writer_emits_exactly_the_fields_the_entry_features_bring_in`, `test_features_writer_leaves_out_the_fields_of_a_key_the_entry_does_not_list`, `test_features_writer_field_set_of_one_product_is_the_same_on_another_machine`, `test_features_writer_unsigned_program_leaves_out_team_id_and_certificate_name`, `test_features_writer_nothing_signable_leaves_out_all_four_signature_fields`, `test_features_writer_browser_extension_carries_the_fields_of_its_keys`, `test_features_writer_records_the_version_of_the_registry_it_used`
- `test_tool_server_names.py` (3): `test_names_document_fixture_registry_knows_one_server_and_one_marketplace`, `test_names_writer_default_names_follow_where_each_server_comes_from`, `test_names_writer_server_names_on_gives_every_server_its_real_name`

## Step 6 onward. Readers, in the ruled order

One scan module per reader: tool-server process join; credentials in reach and used; the
machine report; the fleet report; freshness and completeness; rule groups and effective
mode; the rest. Readers on the earlier repository's unmerged branches are reference only:
the settings reader there keeps masked rule text, which the record format forbids.

## Not carried over

The collector, proxy, prompt capture, dashboard, database and their tests; the evidence
scripts; the test machine's inventory and anything else that names a real machine; the earlier CI
scripts and baselines; the earlier gate branch.
