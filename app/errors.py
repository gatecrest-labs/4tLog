"""Turning exceptions into messages that are safe to send to the browser.

Two kinds of failure reach a route's ``except`` clause:

* **Errors the app raises on purpose**, with a message written for the person
  using it: a validator's ``FilterValidationError`` or ``TimelineInputError``,
  an ``AdomError``, a ``JobLimitError``, and ``FAZError``, whose message the
  FAZ client composes from FortiAnalyzer's own status code and text (useful to
  the operator, e.g. "-11 no permission"). Show these with
  :func:`public_message`: the message text only, never the exception's type,
  repr or traceback.
* **Unexpected failures** (requests/urllib3, the network, a bug) whose text can
  carry URLs, file paths or library internals. Log them in full to the app log
  (Admin -> Logs) with :func:`internal_error` and show a fixed sentence.

:func:`faz_failure` sorts an exception from a FortiAnalyzer call into one of
the two. Never put ``str(exc)``, ``repr(exc)`` or a traceback in a response.
"""

from __future__ import annotations

from app.app_logger import app_log

DEFAULT_PUBLIC = "The request could not be completed."
LOG_POINTER = "Details are in the app log (Admin > Logs)."


def public_message(exc: BaseException, fallback: str = DEFAULT_PUBLIC) -> str:
    """The message an app-raised error was written with (no type, no traceback)."""
    msg = exc.args[0] if exc.args else ""
    if isinstance(msg, str) and msg.strip():
        return msg
    return fallback


def internal_error(component: str, message: str, exc: BaseException, **extra) -> str:
    """Log an unexpected failure in full; return ``message`` for the browser.

    ``message`` is a fixed sentence such as "Self-test could not run"; the
    returned text adds a pointer to the app log.
    """
    app_log("ERROR", component, f"{message}: {type(exc).__name__}: {exc}", **extra)
    return f"{message}. {LOG_POINTER}"


def faz_failure(component: str, exc: BaseException, **extra) -> str:
    """The message to show for a failed FortiAnalyzer call.

    * ``FAZError``: the app-written message (FortiAnalyzer's code and text).
    * requests/urllib3 errors: a short label (timed out, refused, DNS, TLS);
      the full text goes to the app log.
    * anything else is unexpected: logged in full, fixed sentence shown.
    """
    import requests

    from app.faz_client import FAZError, summarize_connection_error

    if isinstance(exc, FAZError):
        return public_message(exc, "FortiAnalyzer returned an error.")
    if isinstance(exc, requests.RequestException):
        label = summarize_connection_error(exc)
        app_log("WARN", component, f"{label}: {type(exc).__name__}: {exc}", **extra)
        return label
    return internal_error(component, "Unexpected error talking to FortiAnalyzer", exc, **extra)
