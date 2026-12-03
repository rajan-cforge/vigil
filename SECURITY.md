# Security policy

## Reporting a vulnerability

Report privately. Use the repository's "Report a vulnerability" button (GitHub private
vulnerability reporting), which the owner enables when the repository is created. Do not
open a public issue for a vulnerability, and do not include a real credential, token or
prompt text in a report; describe the shape instead.

You should get an acknowledgement within 5 working days. This is a small project with
one maintainer, so fixes are best effort and there is no bounty.

## What counts

Vigil reads sensitive places on a developer's machine and writes a record that leaves
it. These are treated as vulnerabilities:

- A credential value, prompt text, command text or permission-rule text appearing in a
  record file, a report page, a log, or program output (invariant INV-A).
- A report page that can be made to run text read from a machine or from a record file
  (invariant INV-B).
- A record or report that states "no" or "none" for something that was not looked at
  (invariant INV-C).
- Anything that lets a scan write outside its output folder, use the network, or change
  the machine it scans.
- A way to weaken the review gate from inside a pull request.

## Supported versions

None yet. Until a first release, only the head of the default branch is supported.
