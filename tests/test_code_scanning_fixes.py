"""Regression tests for the CodeQL code-scanning fixes.

* Error responses show only messages the app wrote; raw library/network
  exception text goes to the app log (py/stack-trace-exposure).
* The login ``next`` link can only lead to a path on this site
  (py/url-redirection).
* The demo FortiAnalyzer's filter tokenizer runs in linear time
  (py/polynomial-redos).
* CI workflows run with a read-only token (actions/missing-workflow-permissions).
"""

import os
import pathlib
import time

import pytest
import requests

ROOT = pathlib.Path(__file__).resolve().parent.parent
LEAKY = "/opt/4tlog/.venv/lib/python3.12/site-packages/requests/adapters.py line 700"


# ── app/errors.py ────────────────────────────────────────────────────────────


def test_public_message_is_the_message_only():
    from app.errors import public_message
    from app.faz_client import FAZError

    assert public_message(FAZError("No permission for the resource", code=-11)) == (
        "No permission for the resource"
    )
    assert public_message(ValueError(), "fallback") == "fallback"
    assert public_message(ValueError("   "), "fallback") == "fallback"


def test_internal_error_logs_detail_and_returns_fixed_sentence():
    from app.app_logger import clear_log_entries, get_log_entries
    from app.errors import internal_error

    clear_log_entries()
    msg = internal_error("test", "Could not do it", RuntimeError(LEAKY))
    assert msg == "Could not do it. Details are in the app log (Admin > Logs)."
    assert LEAKY not in msg
    entry = get_log_entries(component="test")[-1]
    assert entry["level"] == "ERROR" and LEAKY in entry["message"]


def test_faz_failure_sorts_the_three_kinds():
    from app.app_logger import clear_log_entries, get_log_entries
    from app.errors import faz_failure
    from app.faz_client import FAZError

    clear_log_entries()
    assert faz_failure("t", FAZError("FortiAnalyzer error: -11")) == "FortiAnalyzer error: -11"

    conn = requests.ConnectionError(f"HTTPSConnectionPool(host='10.0.0.1'): {LEAKY}")
    assert faz_failure("t", conn) == "Unable to connect"

    unexpected = faz_failure("t", KeyError(LEAKY))
    assert LEAKY not in unexpected and "Admin > Logs" in unexpected

    logged = " ".join(e["message"] for e in get_log_entries(component="t"))
    assert logged.count(LEAKY) == 2  # the connection error and the KeyError


# ── Routes ───────────────────────────────────────────────────────────────────


@pytest.fixture
def app(tmp_path, monkeypatch):
    os.environ.setdefault("SECRET_KEY", "test-secret")
    import app.auth as auth_mod
    import app.faz_targets as faz_targets_mod
    import app.groups as groups_mod

    monkeypatch.setattr(auth_mod, "USERS_FILE", tmp_path / "users.json")
    monkeypatch.setattr(groups_mod, "GROUPS_FILE", tmp_path / "groups.json")
    monkeypatch.setattr(faz_targets_mod, "FAZ_TARGETS_FILE", tmp_path / "faz_targets.json")
    auth_mod.add_user("admin1", "Str0ng!Passw0rd", role="admin")
    faz_targets_mod.create_target("Primary", host="192.168.64.4", adom="root", token="tok")

    from app import create_app

    return create_app()


@pytest.fixture
def client(app):
    return app.test_client()


def _login(client, next_url=None):
    client.get("/login")
    with client.session_transaction() as sess:
        csrf = sess.get("_csrf_token", "")
    url = "/login" if next_url is None else "/login?next=" + requests.utils.quote(next_url)
    return client.post(
        url, data={"username": "admin1", "password": "Str0ng!Passw0rd", "csrf_token": csrf}
    )


def _csrf(client):
    client.get("/admin/api/tabs")
    with client.session_transaction() as sess:
        return sess.get("_csrf_token", "")


@pytest.mark.parametrize(
    "path",
    [
        "/api/log-search/devices?target=Primary",
        "/api/log-search/adoms?target=Primary",
        "/api/conn-timeline/devices?target=Primary",
        "/api/conn-timeline/adoms?target=Primary",
    ],
)
def test_unexpected_faz_failure_is_not_echoed(client, monkeypatch, path):
    from app.app_logger import get_log_entries

    def boom(self, *a, **k):
        raise RuntimeError(LEAKY)

    monkeypatch.setattr("app.faz_client.FAZClient.get_devices", boom)
    monkeypatch.setattr("app.faz_client.FAZClient.get_adoms", boom)
    monkeypatch.setattr("app.faz_client.FAZClient.logout", lambda self: None)
    _login(client)
    resp = client.get(path)
    assert resp.status_code == 502
    body = resp.get_data(as_text=True)
    assert LEAKY not in body and "RuntimeError" not in body
    assert "Admin > Logs" in resp.get_json()["error"]
    assert any(LEAKY in e["message"] for e in get_log_entries(level="ERROR"))


def test_connection_failure_shows_a_short_label(client, monkeypatch):
    def refused(self, *a, **k):
        raise requests.ConnectionError(f"[Errno 111] Connection refused: {LEAKY}")

    monkeypatch.setattr("app.faz_client.FAZClient.get_devices", refused)
    monkeypatch.setattr("app.faz_client.FAZClient.logout", lambda self: None)
    _login(client)
    resp = client.get("/api/log-search/devices?target=Primary")
    assert resp.status_code == 502
    assert resp.get_json() == {"error": "Connection refused"}


def test_faz_error_message_is_still_shown(client, monkeypatch):
    from app.faz_client import FAZError

    def denied(self, *a, **k):
        raise FAZError("No permission for the resource", code=-11)

    monkeypatch.setattr("app.faz_client.FAZClient.get_devices", denied)
    monkeypatch.setattr("app.faz_client.FAZClient.logout", lambda self: None)
    _login(client)
    resp = client.get("/api/log-search/devices?target=Primary")
    assert resp.get_json() == {"error": "No permission for the resource"}


def test_invalid_log_level_is_rejected_with_the_choices(client):
    _login(client)
    resp = client.post(
        "/admin/api/logs/level", json={"level": "LOUD"}, headers={"X-CSRF-Token": _csrf(client)}
    )
    assert resp.status_code == 400
    assert "Invalid log level 'LOUD'" in resp.get_json()["error"]
    assert "TRACE" in resp.get_json()["error"]


def test_selftest_check_hides_unexpected_exception_text():
    from app.faz_selftest import _run_one

    def boom(client, sample):
        raise RuntimeError(LEAKY)

    entry = _run_one(None, ("x", "X", "feature", (), boom), {})
    assert entry["status"] == "error"
    assert LEAKY not in entry["message"] and "Admin > Logs" in entry["message"]


# ── Login redirect ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "next_url, expected",
    [
        ("/log-search", "/log-search"),
        ("/\\evil.example", "/evil.example"),  # browsers read "\" as "/"
        ("/\\\\evil.example/x", "/evil.example/x"),
        ("\\/evil.example", "/evil.example"),
    ],
)
def test_next_link_stays_on_site(client, next_url, expected):
    resp = _login(client, next_url)
    assert resp.status_code == 302
    assert resp.headers["Location"] == expected


@pytest.mark.parametrize(
    "next_url",
    ["//evil.example", "https://evil.example/", "/\t/evil.example", "/\n/evil.example"],
)
def test_next_link_off_site_falls_back(client, next_url):
    resp = _login(client, next_url)
    assert resp.status_code == 302
    location = resp.headers["Location"]
    assert "evil.example" not in location


def test_safe_redirect_rejects_backslash_tricks():
    from app.routes.auth_routes import _clean_next, _safe_redirect

    assert _clean_next("/\\evil.example") == "/evil.example"
    assert _clean_next("/\t/x") == "//x"
    assert not _safe_redirect("/\t/evil.example")
    assert not _safe_redirect("/login")
    assert _safe_redirect("/admin")


# ── Demo FortiAnalyzer tokenizer ─────────────────────────────────────────────


def test_demo_tokenizer_is_linear_on_long_runs():
    from app.demo_faz import _tokenize

    for text in ("-" * 100_000, "a" * 100_000 + "=", " " * 100_000 + "-"):
        started = time.monotonic()
        with pytest.raises(ValueError, match="cannot parse filter"):
            _tokenize(text)
        assert time.monotonic() - started < 1.0


def test_demo_tokenizer_reads_what_build_filter_expression_emits():
    from app.demo_faz import _tokenize

    assert _tokenize('(srcip=="10.0.0.1" or srcip>=10.0.0.0) and (dstport==443)') == [
        ("(",),
        ("cmp", "srcip", "==", "10.0.0.1"),
        ("or",),
        ("cmp", "srcip", ">=", "10.0.0.0"),
        (")",),
        ("and",),
        ("(",),
        ("cmp", "dstport", "==", "443"),
        (")",),
    ]
    # A quoted value may hold spaces and parentheses; "android" is a field, not "and".
    assert _tokenize('app == "a (b) c" AND android!=x') == [
        ("cmp", "app", "==", "a (b) c"),
        ("and",),
        ("cmp", "android", "!=", "x"),
    ]
    assert _tokenize("") == []


# ── Workflow permissions ─────────────────────────────────────────────────────


@pytest.mark.parametrize("name", ["ci.yml", "sensitive-string-check.yml", "helm.yml"])
def test_workflows_use_a_read_only_token(name):
    text = (ROOT / ".github" / "workflows" / name).read_text()
    assert "\npermissions:\n  contents: read\n" in text
