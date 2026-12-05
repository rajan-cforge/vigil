"""The machine report page: one static HTML file, its data in one JSON block, placed by its script as text only.

INV-B: no innerHTML, no eval, no inline event handler; text enters through textContent. The page makes no network
request (design rulings 7; the owner's approval of system fonts). Fixtures are the record format's worked examples.
"""

from __future__ import annotations

import json
import re
import stat
from pathlib import Path

import pytest

from tests.record import spec
from vigil.record import read_record
from vigil.report import model, page

HOSTILE = "<script>alert('zq')</script> </script><!--"


def _record(tmp_path: Path, lines: list[dict]) -> Path:
    path = tmp_path / "vigil-example.jsonl"
    path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    return path


def _examples() -> list[dict]:
    return [spec.example(7), *(spec.example(number) for number in range(1, 7))]


def _data(html: str) -> object:
    block = re.search(r'<script type="application/json" id="vigil-data">(.*?)</script>', html, re.DOTALL)
    assert block is not None
    return json.loads(block.group(1))


@pytest.mark.happy
def test_machine_report_html_carries_the_view_as_its_one_json_block(tmp_path: Path) -> None:
    """The page's data is exactly machine_view's, in one JSON block the script reads."""
    view = model.machine_view(read_record(_record(tmp_path, _examples())))
    html = page.machine_report_html(view)
    assert html.startswith("<!doctype html>")
    assert _data(html) == view
    assert html.count('type="application/json"') == 1


@pytest.mark.unhappy
def test_machine_report_html_never_lets_a_value_out_of_its_json_block(tmp_path: Path) -> None:
    """A hostile name is escaped inside the block: no tag, comment or line separator from it reaches the markup."""
    item = spec.example(1)
    item["ai_agent"]["name"] = HOSTILE
    view = model.machine_view(read_record(_record(tmp_path, [spec.example(7), item])))
    html = page.machine_report_html(view)
    assert "alert('zq')" in json.dumps(_data(html))
    assert "<script>alert" not in html and "<!--" not in html and " " not in html
    assert html.count("</script>") == 2


@pytest.mark.happy
def test_machine_report_html_places_text_only_and_makes_no_request() -> None:
    """The template uses textContent, never innerHTML, eval, an inline handler, a remote font or any URL fetch."""
    html = page.machine_report_html(model.machine_view(read_record(Path("/nonexistent"))))
    assert "textContent" in html
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert forbidden not in html
    assert not re.search(r"\son[a-z]+\s*=", html)
    assert not re.search(r"https?://|//fonts|@import|<link|src=", html)


@pytest.mark.happy
def test_write_machine_report_writes_one_owner_only_file(tmp_path: Path) -> None:
    """The report is written next to nothing else, mode 600, and its path returned."""
    out = page.write_machine_report(_record(tmp_path, _examples()), tmp_path / "report.html")
    assert out == tmp_path / "report.html"
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert _data(out.read_text(encoding="utf-8"))["agents"]


@pytest.mark.unhappy
def test_write_machine_report_of_an_unreadable_record_says_so(tmp_path: Path) -> None:
    """A record that cannot be read still gives a page, whose data carries the reader's refusal."""
    out = page.write_machine_report(tmp_path / "missing.jsonl", tmp_path / "report.html")
    assert _data(out.read_text(encoding="utf-8"))["refused"] == "the file cannot be read"


@pytest.mark.unhappy
def test_write_machine_report_refuses_to_replace_a_file_or_follow_a_link(tmp_path: Path) -> None:
    """An existing name, a link included, is not overwritten; the error names no path."""
    target = tmp_path / "report.html"
    target.write_text("mine", encoding="utf-8")
    with pytest.raises(page.ReportError, match="^the report file already exists$"):
        page.write_machine_report(_record(tmp_path, _examples()), target)
    link = tmp_path / "link.html"
    link.symlink_to(tmp_path / "elsewhere.html")
    with pytest.raises(page.ReportError):
        page.write_machine_report(_record(tmp_path, _examples()), link)
    assert target.read_text(encoding="utf-8") == "mine" and not (tmp_path / "elsewhere.html").exists()


@pytest.mark.happy
def test_ReportError_is_an_exception_that_keeps_its_message() -> None:
    """ReportError carries a fixed sentence and nothing else."""
    assert str(page.ReportError("the report file cannot be written")) == "the report file cannot be written"


@pytest.mark.unhappy
def test_ReportError_for_a_folder_that_cannot_be_written(tmp_path: Path) -> None:
    """A report into a folder that does not exist is refused with a fixed sentence."""
    with pytest.raises(page.ReportError, match="^the report file cannot be written$"):
        page.write_machine_report(_record(tmp_path, _examples()), tmp_path / "missing" / "report.html")


@pytest.mark.happy
def test_machine_report_html_has_a_section_for_connections_ports_and_activity() -> None:
    """The page shows the details table and the possible AI tools, placed as text."""
    html = page.machine_report_html(model.machine_view(read_record(Path("/nonexistent"))))
    assert 'id = "details"' in html and "Possible AI tools, not assessed" in html


@pytest.mark.happy
def test_machine_report_html_heads_the_page_with_the_computer_name() -> None:
    """The heading is the computer name; the network host name follows in the line below it."""
    html = page.machine_report_html(model.machine_view(read_record(Path("/nonexistent"))))
    assert 'el("h1", m.computer)' in html
    assert html.index("m.computer") < html.index("m.host")


@pytest.mark.happy
def test_machine_report_html_has_a_findings_section_whose_rank_class_comes_from_a_fixed_list() -> None:
    """The findings table is drawn by the script; a rank outside the five becomes Not checked, so no record value
    becomes a class name."""
    html = page.machine_report_html(model.machine_view(read_record(Path("/nonexistent"))))
    assert 'risks.id = "findings"' in html and "hasOwnProperty.call(RANK, f.rank)" in html
