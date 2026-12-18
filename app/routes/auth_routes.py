import threading
import time
from collections import defaultdict
from urllib.parse import urlparse

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for

from app import registry
from app.app_logger import app_log
from app.auth import authenticate
from app.groups import get_allowed_tabs
from app.sso_verify import verify_token

# In-memory sliding-window rate limiter for /login:
# 10 attempts per IP per 10 minutes, 5 attempts per username per 10 minutes.
_WINDOW_SECONDS = 600
_IP_MAX = 10
_USER_MAX = 5
_USER_FAILURES_MAX_KEYS = 10_000

_lock = threading.Lock()
_ip_failures: dict[str, list[float]] = defaultdict(list)
_user_failures: dict[str, list[float]] = defaultdict(list)


def _norm_username(username: str) -> str:
    return username.strip().lower()


def _is_rate_limited(ip: str, username: str) -> bool:
    now = time.monotonic()
    cutoff = now - _WINDOW_SECONDS
    norm = _norm_username(username)
    with _lock:
        _ip_failures[ip] = [t for t in _ip_failures[ip] if t > cutoff]
        _user_failures[norm] = [t for t in _user_failures[norm] if t > cutoff]
        return len(_ip_failures[ip]) >= _IP_MAX or len(_user_failures[norm]) >= _USER_MAX


def _record_failure(ip: str, username: str) -> None:
    now = time.monotonic()
    norm = _norm_username(username)
    with _lock:
        _ip_failures[ip].append(now)
        if len(_user_failures) >= _USER_FAILURES_MAX_KEYS and norm not in _user_failures:
            oldest_key = next(iter(_user_failures))
            del _user_failures[oldest_key]
        _user_failures[norm].append(now)


def _clear_failures(ip: str, username: str) -> None:
    norm = _norm_username(username)
    with _lock:
        _ip_failures.pop(ip, None)
        _user_failures.pop(norm, None)


def _clean_next(url: str) -> str:
    """``url`` without backslashes and ASCII control characters.

    Browsers read a backslash as a forward slash and drop tabs and newlines, so
    ``/\\evil.example`` or ``/<TAB>/evil.example`` would leave the site even
    though they parse as a local path. Callers check and redirect to this same
    cleaned value.
    """
    return "".join(ch for ch in url if ch != "\\" and ch >= " " and ch != "\x7f")


def _safe_redirect(url: str) -> bool:
    """Return True only for same-site relative paths (checked after cleaning)."""
    url = _clean_next(url)
    parsed = urlparse(url)
    return (
        not parsed.scheme
        and not parsed.netloc
        and parsed.path.startswith("/")
        and not url.startswith("//")
        and url != "/login"
    )


bp = Blueprint("auth", __name__)


def _first_allowed_url(allowed_tabs: list) -> str:
    for key, meta in registry.get_registry().items():
        if key in allowed_tabs:
            return url_for(meta["endpoint"])
    return url_for("auth.login")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            flash("Username and password are required.", "danger")
            return render_template("login.html"), 400

        ip = request.remote_addr or ""
        if _is_rate_limited(ip, username):
            app_log("WARN", "auth", "Login rate-limited", username=username, remote=ip)
            flash("Too many failed attempts. Please wait before trying again.", "danger")
            return render_template("login.html"), 429

        auth_result = authenticate(username, password)
        if auth_result is not None:
            role, ad_groups = auth_result
            _clear_failures(ip, username)
            session.clear()
            session.permanent = True
            session["user"] = username
            session["role"] = role
            session["ad_groups"] = ad_groups
            session["auth_source"] = "local"
            allowed = list(get_allowed_tabs(username, ad_groups=ad_groups, role=role))
            session["allowed_tabs"] = allowed
            session["login_at"] = int(time.time())
            app_log("INFO", "auth", "Login successful", username=username, role=session["role"])
            next_url = _clean_next(request.args.get("next", "").strip())
            if next_url and _safe_redirect(next_url):
                # Rebuilt as one leading "/" plus the rest, so the target can
                # only ever be a path on this site.
                return redirect("/" + next_url.lstrip("/"))
            if not allowed:
                flash(
                    "Your account has no tabs assigned. Contact an administrator.",
                    "warning",
                )
            return redirect(_first_allowed_url(allowed))

        _record_failure(ip, username)
        app_log("WARN", "auth", "Failed login attempt", username=username, remote=ip)
        flash("Invalid credentials.", "danger")
        return render_template("login.html"), 401
    return render_template("login.html")


@bp.route("/sso/login")
def sso_login():
    token = request.args.get("token", "")
    username = verify_token(token)
    if username is None:
        abort(403)
    session.clear()
    session.permanent = True
    session["user"] = username
    session["role"] = "sso"  # truthy sentinel -- see decorators.py::_revalidate_session();
    # None would pass the initial redirect and then get silently logged out on
    # the next request, since that function clears any session lacking a
    # truthy role for a username absent from users.json.
    session["ad_groups"] = []
    session["auth_source"] = "sso"
    allowed = list(get_allowed_tabs(username, ad_groups=[], role="sso"))
    session["allowed_tabs"] = allowed
    session["login_at"] = int(time.time())
    session["sso_login_at"] = time.time()
    app_log("INFO", "auth", "SSO login successful", username=username)
    if not allowed:
        flash(
            "Your account has no tabs assigned. Contact an administrator.",
            "warning",
        )
    return redirect(_first_allowed_url(allowed))


@bp.route("/logout", methods=["POST"])
def logout():
    username = session.get("user", "unknown")
    app_log("INFO", "auth", "Logout", username=username)
    session.clear()
    return redirect(url_for("auth.login"))
