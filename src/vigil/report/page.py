"""The machine report page: one static HTML file that shows machine_view's data.

The data travels in one <script type="application/json"> block with <, >, &, U+2028 and U+2029 escaped, so no value
can close the block or open markup. The page's own script reads it with JSON.parse and places every value with
textContent (INV-B): no innerHTML, no eval, no inline handler. Styles are inline and the fonts are the system's, so
the page makes no network request. The file is created new, mode 600, and never replaces an existing name.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from vigil.record import read_record
from vigil.report.model import machine_view

_STYLE = """
*{box-sizing:border-box}body{margin:0;background:#F9FAFB;color:#111827;font:14px/1.45 -apple-system,
BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}.app{display:flex;min-height:100vh}
aside{width:220px;background:#fff;border-right:1px solid #E5E7EB;padding:16px 12px}
.brand{font-size:17px;font-weight:700;padding:0 8px 16px;color:#0284C7}nav a{display:block;padding:7px 8px;
border-radius:6px;color:#374151;text-decoration:none}nav a:hover{background:#E0F2FE;color:#075985}
.note{margin-top:20px;padding:10px;border-radius:8px;background:#F9FAFB;font-size:12px;color:#6B7280}
main{flex:1;min-width:0;padding:24px;display:flex;flex-direction:column;gap:20px}
header h1{margin:0;font-size:18px}header p{margin:4px 0 0;color:#6B7280;font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.card,section{background:#fff;border:1px solid #E5E7EB;border-radius:8px}.card{padding:14px 16px}
.card .label{font-size:12px;color:#6B7280;font-weight:500}.card .big{font-size:22px;font-weight:700;margin:4px 0}
.card .sub{font-size:12px;color:#6B7280}section h2{margin:0;padding:14px 16px;font-size:15px;
border-bottom:1px solid #E5E7EB}table{width:100%;border-collapse:collapse;font-size:13px}
th{background:#F9FAFB;color:#6B7280;font-size:11px;text-transform:uppercase;letter-spacing:.05em;text-align:left;
font-weight:500}th,td{padding:9px 16px;border-top:1px solid #F3F4F6;vertical-align:top}
.unknown{color:#6B7280;border:1px dashed #9CA3AF;border-radius:999px;padding:1px 8px;font-size:12px}
.banner{background:#FEE2E2;color:#991B1B;border-radius:8px;padding:12px 16px}details{font-size:12px;color:#6B7280}
ul{margin:8px 16px 14px;padding-left:18px}
.badge{display:inline-block;border-radius:999px;padding:1px 8px;font-size:11px;font-weight:600;color:#fff}
.critical{background:#DC2626}.high{background:#EA580C}.medium{background:#CA8A04}.low{background:#2563EB}
.not-checked{background:#fff;color:#6B7280;border:1px dashed #9CA3AF}.sub{font-size:12px;color:#6B7280}
"""

_SCRIPT = """
(function () {
  "use strict";
  var data = JSON.parse(document.getElementById("vigil-data").textContent);
  function el(tag, text, cls) {
    var node = document.createElement(tag);
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    if (cls) { node.className = cls; }
    return node;
  }
  function add(parent, child) { parent.appendChild(child); return child; }
  function shown(value) {
    var text = String(value);
    return /^(Unknown|Not in this record|Invalid value|Unrecognised value)/.test(text) ? el("span", text, "unknown")
      : el("span", text);
  }
  var main = document.getElementById("main");
  var m = data.machine;
  var head = add(main, el("header"));
  add(head, el("h1", m.computer));
  add(head, el("p", "host " + m.host + " \\u00b7 local host " + m.local_host + " \\u00b7 " + m.user +
    " \\u00b7 serial " + m.serial + " \\u00b7 macOS " + m.os_version +
    " \\u00b7 scanned " + m.scanned_at + " \\u00b7 Vigil " + m.vigil_version +
    " \\u00b7 registry " + m.registry_version));
  if (data.refused) { add(main, el("div", "This record could not be used: " + data.refused + ".", "banner")); }
  var cards = add(main, el("div", null, "cards"));
  function card(label, count, sub) {
    var c = add(cards, el("div", null, "card"));
    add(c, el("div", label, "label"));
    add(c, el("div", typeof count === "object" ? count.text : count, "big"));
    if (sub) { add(c, el("div", sub, "sub")); }
    if (typeof count === "object" && count.reasons.length) {
      var d = add(c, el("details"));
      add(d, el("summary", "Why some are unknown"));
      var list = add(d, el("ul"));
      count.reasons.forEach(function (r) { add(list, el("li", r)); });
    }
  }
  var k = data.counts;
  card("Agents", k.agents, k.ai_apps + " AI apps");
  card("Running", k.running);
  card("Act without asking", k.act_without_asking);
  card("Credentials in reach", k.credentials_in_reach);
  card("Checked", typeof data.checked.products === "number" ? "Checked for " + data.checked.products +
    " known AI products" : data.checked.products);
  var risks = add(main, el("section"));
  risks.id = "findings";
  add(risks, el("h2", "Findings"));
  var ftable = add(risks, el("table"));
  var frow = add(add(ftable, el("thead")), el("tr"));
  ["Severity", "Finding", "Agent", "Evidence", "Fix"].forEach(function (h) { add(frow, el("th", h)); });
  var fbody = add(ftable, el("tbody"));
  var RANK = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "not-checked": "Not checked"};
  data.findings.forEach(function (f) {
    var r = add(fbody, el("tr"));
    var rank = Object.prototype.hasOwnProperty.call(RANK, f.rank) ? f.rank : "not-checked";
    add(add(r, el("td")), el("span", RANK[rank], "badge " + rank));
    var what = add(r, el("td"));
    add(what, el("div", f.title));
    add(what, el("div", f.so_what, "sub"));
    if (f.unconfirmed) { add(what, el("div", f.unconfirmed, "sub")); }
    add(r, el("td", f.agent));
    add(r, el("td", f.evidence.join("; ")));
    add(r, el("td", f.fix));
  });
  var agents = add(main, el("section"));
  agents.id = "agents";
  add(agents, el("h2", "Agents and AI apps"));
  var table = add(agents, el("table"));
  var row = add(add(table, el("thead")), el("tr"));
  ["Name", "Type", "Status", "Without asking", "Credentials in reach", "Last active"].forEach(function (h) {
    add(row, el("th", h));
  });
  var body = add(table, el("tbody"));
  if (!data.agents.length) {
    var empty = add(add(body, el("tr")), el("td", "No known AI product was found. That is what was checked for, " +
      "not proof that there is no AI on this Mac: see what was not checked below."));
    empty.colSpan = 6;
  }
  data.agents.forEach(function (a) {
    var r = add(body, el("tr"));
    add(add(r, el("td")), el("strong", a.name)).after(" " + a.version);
    [a.type, a.status, a.without_asking, a.credentials, a.last_active].forEach(function (v) {
      add(add(r, el("td")), shown(v));
    });
  });
  var details = add(main, el("section"));
  details.id = "details";
  add(details, el("h2", "Connections, listening ports and activity"));
  var dtable = add(details, el("table"));
  var drow = add(add(dtable, el("thead")), el("tr"));
  ["Name", "Tool servers", "Hooks", "Plugins", "Listening ports", "Credentials used", "Last 7 days"].forEach(
    function (h) { add(drow, el("th", h)); });
  var dbody = add(dtable, el("tbody"));
  data.details.forEach(function (d) {
    var r = add(dbody, el("tr"));
    add(add(r, el("td")), el("strong", d.name));
    [d.tool_servers, d.hooks, d.plugins, d.listening, d.credentials_used, d.activity].forEach(function (v) {
      add(add(r, el("td")), shown(v));
    });
  });
  var checked = add(main, el("section"));
  checked.id = "checked";
  add(checked, el("h2", "What was checked, and what was not"));
  var list = add(checked, el("ul"));
  data.checked.readers.forEach(function (r) { add(list, el("li", r.name + ": " + r.state)); });
  add(list, el("li", "Looked for and not found: " + data.checked.not_found));
  add(list, el("li", "Possible AI tools, not assessed: " + data.checked.possible_tools));
  var p = data.problems;
  add(list, el("li", "Lines the reader rejected: " + p.rejected_lines + "; values shown as invalid: " +
    p.invalid_values + "; values shown as unrecognised: " + p.unrecognised_values));
  if (p.item_refused.length) { add(list, el("li", "Items the scan refused to write: " + p.item_refused.join(", "))); }
}());
"""

_SHELL = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>Vigil machine report</title><style>{style}</style></head>
<body><div class="app"><aside><div class="brand">Vigil</div><nav><a href="#main">Overview</a>
<a href="#findings">Findings</a><a href="#agents">Agents</a><a href="#details">Connections and activity</a>
<a href="#checked">What was checked</a></nav>
<div class="note">Read-only scan. This report stays on this Mac and makes no network request.</div></aside>
<main id="main"></main></div>
<script type="application/json" id="vigil-data">{data}</script>
<script>{script}</script></body></html>
"""
_ESCAPES = {"<": "\\u003c", ">": "\\u003e", "&": "\\u0026", " ": "\\u2028", " ": "\\u2029"}


class ReportError(Exception):
    """The report file cannot be written. The message never names a path or a value."""


def _json(view: object) -> str:
    text = json.dumps(view, ensure_ascii=False, sort_keys=True)
    return "".join(_ESCAPES.get(char, char) for char in text)


def machine_report_html(view: dict[str, object]) -> str:
    """Return the machine report page for machine_view's data."""
    return _SHELL.replace("{style}", _STYLE).replace("{script}", _SCRIPT).replace("{data}", _json(view))


def write_machine_report(record_path: Path, out_path: Path) -> Path:
    """Read one record file and write its machine report to a new file, mode 600; return the report's path."""
    html = machine_report_html(machine_view(read_record(record_path))).encode("utf-8")
    try:
        descriptor = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise ReportError("the report file already exists") from None
    except OSError:
        raise ReportError("the report file cannot be written") from None
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(html)
    return Path(out_path)
