# The one rule for every approval the gate asks for (size exception,
# dependency change, gate change). To be used by the size check under tools/ (docs/review-gate.md).
#
# Input: the pull request's reviews as GitHub lists them (chronological order,
# per the REST reference), reduced by the gate to state, commit_id, user.login
# and the markers the text names.
#
# Each account's most recent non-pending review is the one that counts. It
# approves a marker only if it is APPROVED, was made on the current head
# commit, comes from a listed approver who is not the pull request's author,
# and names the marker. Logins are compared without regard to case, as GitHub
# treats them.
#
# commit_id is recorded by GitHub when the review is submitted: it is the
# commit the reviewer chose, or the pull request's latest commit by default.
# The pull request's author cannot approve their own pull request, so the
# author cannot set it. A commit pushed after the approval has no approval.

def approval($marker; $approvers; $author; $head):
  ($approvers | map(ascii_downcase)) as $listed
  | ($author | ascii_downcase) as $by_author
  | ( [ .[] | select((.user.login | type) == "string" and .state != "PENDING") ]
      | group_by(.user.login | ascii_downcase) | map(last)
      | map(select(.state == "APPROVED" and .commit_id == $head))
      | map(select((.user.login | ascii_downcase) as $login
                   | $login != $by_author and any($listed[]; . == $login)))
      | map(select((.body // "") | split(" ") | any(.[]; . == $marker)))
      | first ) as $review
  | if $review == null then { granted: false, by: null }
    else { granted: true, by: $review.user.login } end;
