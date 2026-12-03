# One-off ruleset check. Run by hand when the ruleset is created or changed:
#
#   gh api repos/OWNER/REPO/rulesets                       # find the ruleset id
#   gh api repos/OWNER/REPO/rulesets/ID > /tmp/ruleset.json
#   jq -r --slurpfile expected .github/review-gate/expected-ruleset.json \
#      -f .github/review-gate/ruleset-drift.jq /tmp/ruleset.json
#
# Prints one line per way the live ruleset is weaker than expected-ruleset.json,
# then a last line: "OK" or "DRIFT: n". It reads two JSON documents and changes
# nothing. Run it as the owner: another account may not be shown bypass_actors,
# and a missing list is reported as drift.

$expected[0] as $e
| . as $a
| ([ $a.rules[]? | { key: .type, value: (.parameters // {}) } ] | from_entries) as $rules
| ($rules.pull_request) as $review
| ($rules.required_status_checks) as $checks
| ([ $checks.required_status_checks[]? | { key: .context, value: .integration_id } ] | from_entries) as $sources
| [
    (if $a.enforcement != $e.enforcement
     then "enforcement is \($a.enforcement | tojson), expected \($e.enforcement | tojson)" else empty end),

    (if $a.target != $e.target
     then "target is \($a.target | tojson), expected \($e.target | tojson)" else empty end),

    (($a.conditions.ref_name.include? // null) as $include
     | if ($include | type) != "array" then "conditions.ref_name.include is missing"
       elif ([ $e.include_any_of[] | select(. as $w | $include | index($w)) ] | length) == 0
       then "conditions.ref_name.include names none of \($e.include_any_of | tojson)"
       else empty end),

    (($a.conditions.ref_name.exclude? // null) as $exclude
     | if ($exclude | type) != "array" then "conditions.ref_name.exclude is missing"
       elif ($exclude | length) > 0 then "conditions.ref_name.exclude is not empty (\($exclude | length) entries)"
       else empty end),

    (if ($a.bypass_actors | type) != "array" then "bypass_actors is not visible to this account"
     elif ($a.bypass_actors | length) > 0 then "bypass_actors has \($a.bypass_actors | length) entries, expected none"
     else empty end),

    ($e.required_rule_types[] | select($rules[.] == null) | "rule \(. | tojson) is missing"),

    ($e.pull_request | to_entries[]
     | .key as $k | .value as $want | ($review[$k]? // null) as $have
     | if ($want | type) == "number"
       then (if ($have | type) != "number" or $have < $want
             then "pull_request.\($k) is \($have | tojson), expected at least \($want)" else empty end)
       else (if $have != $want
             then "pull_request.\($k) is \($have | tojson), expected \($want | tojson)" else empty end)
       end),

    (if $e.strict_required_status_checks_policy and ($checks.strict_required_status_checks_policy? != true)
     then "required status checks do not require the branch to be up to date" else empty end),

    ($e.required_status_checks[]
     | .context as $c | .integration_id as $id
     | if ($sources | has($c) | not) then "required status check \($c | tojson) is missing"
       elif $sources[$c] != $id
       then "required status check \($c | tojson) is not bound to integration \($id) (actual: \($sources[$c] | tojson))"
       else empty end)
  ] as $drift
| ($drift[]), (if ($drift | length) == 0 then "OK" else "DRIFT: \($drift | length)" end)
