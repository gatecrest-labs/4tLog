"""The Log Search entry viewer's plain-English wording and tabs.

Runs app/static/js/log_detail.js under node.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app.conn_timeline import ALLOWED_ACTIONS, DENIED_ACTIONS

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "tests" / "js" / "render_log_detail.js"
SCRIPT = ROOT / "app" / "static" / "js" / "log_detail.js"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

TABS = ("summary", "who", "traffic", "rule", "all")


def _call(fn, *args):
    out = subprocess.run(
        ["node", str(HARNESS), str(SCRIPT)],
        input=json.dumps([{"name": "r", "fn": fn, "args": list(args)}]),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout)["r"]


def _describe(row, logtype="traffic"):
    return _call("describeEntry", row, logtype)


def _traffic(**kw):
    row = {
        "date": "2026-12-22",
        "time": "14:14:07",
        "devname": "BRANCH-FW01",
        "srcip": "10.20.1.45",
        "srcname": "LAPTOP-1",
        "dstip": "203.0.113.80",
        "dstcountry": "Germany",
        "srccountry": "Reserved",
        "service": "HTTPS",
        "dstport": "443",
        "app": "YouTube",
        "policyid": "12",
        "policyname": "Guest",
        "action": "deny",
        "sentbyte": "0",
        "rcvdbyte": "0",
    }
    row.update(kw)
    return row


def test_blocked_traffic_reads_as_a_sentence():
    d = _describe(_traffic())
    assert (d["tone"], d["label"]) == ("blocked", "BLOCKED")
    assert d["sentence"] == (
        "On Dec 22, 2026 at 2:14:07 PM, the firewall BRANCH-FW01 blocked "
        "LAPTOP-1 (10.20.1.45) from reaching 203.0.113.80 in Germany, "
        "using secure web browsing (HTTPS, port 443)."
    )
    facts = dict(d["facts"])
    assert facts["Why"] == 'Blocked by rule "Guest" (#12)'
    assert facts["Data moved"] == "None, it was stopped before anything was sent"


def test_allowed_traffic_reports_duration_and_data():
    d = _describe(_traffic(action="close", duration="125", sentbyte="14336", rcvdbyte="2202009"))
    assert (d["tone"], d["label"]) == ("allowed", "ALLOWED")
    assert "allowed LAPTOP-1 (10.20.1.45) to reach" in d["sentence"]
    assert "lasted 2 min 5 sec, sent 14 KB and received 2.1 MB" in d["sentence"]


def test_verdicts_match_the_connection_timeline():
    for action in ALLOWED_ACTIONS:
        assert _describe(_traffic(action=action))["tone"] == "allowed", action
    for action in DENIED_ACTIONS:
        assert _describe(_traffic(action=action))["tone"] == "blocked", action


def test_failed_connection_is_neither_allowed_nor_blocked():
    d = _describe(_traffic(action="ip-conn"))
    assert (d["tone"], d["label"]) == ("other", "CONNECTION FAILED")
    assert "never completed" in d["sentence"]


def test_unknown_action_is_shown_as_written():
    d = _describe(_traffic(action="quarantine-x"))
    assert (d["tone"], d["label"]) == ("other", "QUARANTINE-X")
    assert "allowed" not in d["sentence"] and "blocked" not in d["sentence"]


def test_security_profile_block_on_an_accepted_session_is_called_out():
    d = _describe(_traffic(action="close", utmaction="blocked", sentbyte="100", rcvdbyte="100"))
    assert d["tone"] == "warn"
    assert "security filter blocked" in d["sentence"]


def test_rule_zero_is_explained():
    d = _describe(_traffic(policyid="0", policyname=""))
    assert dict(d["facts"])["Why"] == "No firewall rule allowed it (rule #0, the default block)"


@pytest.mark.parametrize(
    ("logtype", "row", "expected"),
    [
        (
            "webfilter",
            {
                "srcip": "10.0.0.1",
                "hostname": "bet.example.com",
                "catdesc": "Gambling",
                "action": "blocked",
            },
            "blocked 10.0.0.1 from visiting bet.example.com (Gambling category)",
        ),
        (
            "attack",
            {
                "srcip": "198.51.100.9",
                "dstip": "10.0.0.2",
                "attack": "SSH.Brute.Force",
                "severity": "high",
                "action": "dropped",
            },
            'blocked a high-severity attack "SSH.Brute.Force" from 198.51.100.9 against 10.0.0.2',
        ),
        (
            "attack",
            {"srcip": "198.51.100.9", "attack": "X.Y", "action": "detected"},
            'detected but did not block an attack "X.Y" from 198.51.100.9',
        ),
        (
            "virus",
            {"srcip": "10.0.0.1", "virus": "EICAR_TEST_FILE", "action": "blocked"},
            'blocked a file containing the virus "EICAR_TEST_FILE"',
        ),
        (
            "app-ctrl",
            {"srcip": "10.0.0.1", "app": "Dropbox", "action": "pass"},
            "allowed 10.0.0.1 to use the application Dropbox",
        ),
        (
            "event",
            {
                "msg": "Administrator login failed",
                "user": "admin",
                "status": "failed",
                "action": "login",
            },
            "recorded: Administrator login failed (user admin)",
        ),
    ],
)
def test_sentence_per_log_type(logtype, row, expected):
    assert expected in _describe(row, logtype)["sentence"]


@pytest.mark.parametrize(
    "logtype",
    ["traffic", "webfilter", "attack", "virus", "app-ctrl", "event", "dlp", "voip"],
)
@pytest.mark.parametrize("row", [{}, {"action": "accept"}, {"sentbyte": "junk", "duration": ""}])
def test_sparse_rows_never_leak_placeholders(logtype, row):
    d = _describe(row, logtype)
    html = "".join(_call("detailTabHtml", tab, row, logtype) for tab in TABS)
    text = json.dumps(d) + html
    for bad in ("undefined", "NaN", "null", "[object"):
        assert bad not in text
    assert d["sentence"].endswith(".")


def test_hostile_values_are_escaped_on_every_tab():
    evil = "<img src=x onerror=alert(1)>"
    row = _traffic(srcname=evil, policyname=evil, app=evil, devname=evil, action=evil, msg=evil)
    row[evil] = evil
    for tab in TABS:
        assert "<img" not in _call("detailTabHtml", tab, row, "traffic"), tab


def test_all_fields_tab_labels_and_keeps_every_field():
    html = _call("detailTabHtml", "all", _traffic(mystery_field="42"), "traffic")
    assert "Source address" in html and "srcip" in html
    assert "mystery_field" in html and "42" in html


def _drive(script):
    out = subprocess.run(
        ["node", str(ROOT / "tests" / "js" / "drive_log_detail.js"), str(SCRIPT)],
        input=script,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout)


def test_previous_and_next_stop_at_the_ends():
    first, last, past = _drive(
        "const rows=[{srcip:'10.0.0.1'},{srcip:'10.0.0.2'}];"
        "openLogDetail(rows,0,'traffic');const a=state();"
        "press('ArrowRight');const b=state();press('ArrowRight');[a,b,state()]"
    )
    assert (first["title"], first["prev"], first["next"]) == ("Log entry 1 of 2", False, True)
    assert (last["title"], last["prev"], last["next"]) == ("Log entry 2 of 2", True, False)
    assert past == last


def test_a_single_result_has_nowhere_to_step():
    s = _drive("openLogDetail([{}],0,'traffic');state()")
    assert (s["prev"], s["next"]) == (False, False)


def test_escape_closes_and_reports_the_last_entry_viewed():
    closed_at, is_open, title_after = _drive(
        "let at=null;openLogDetail([{},{},{}],0,'traffic',(i)=>{at=i});"
        "press('ArrowRight');press('ArrowRight');press('Escape');press('ArrowLeft');"
        "[at,state().open,state().title]"
    )
    assert closed_at == 2 and is_open is False and title_after == "Log entry 3 of 3"


def test_chosen_tab_is_kept_while_stepping():
    body = _drive(
        "openLogDetail([{},{srcip:'10.9.9.9'}],0,'traffic');showLogDetailTab('who');"
        "press('ArrowRight');state().body"
    )
    assert "Source (who started it)" in body and "10.9.9.9" in body


def test_page_has_the_pop_up_markup():
    page = (ROOT / "app" / "templates" / "log_search.html").read_text()
    for element_id in (
        "logDetail",
        "detailDialog",
        "detailTitle",
        "detailPrev",
        "detailNext",
        "detailClose",
        "detailBody",
    ):
        assert f'id="{element_id}"' in page
    for tab in TABS:
        assert f'data-tab="{tab}"' in page
    assert page.index("js/log_detail.js") < page.index("js/log_search.js")
