# Log Entry Detail Viewer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans.

**Goal:** Click a Log Search result to read it in plain English, with Previous/Next.

**Architecture:** New `app/static/js/log_detail.js` (wording + pop-up), fed by the rows
`log_search.js` already holds. No server change.

**Tech Stack:** Plain JavaScript, existing modal CSS, pytest driving a node harness.

**Spec:** `docs/superpowers/specs/2026-12-22-log-detail-viewer-design.md`

## Global Constraints
- No new dependencies, routes or FortiAnalyzer calls.
- Every value from a log is HTML-escaped.
- Missing values are omitted; unknown actions are shown as written.
- Verdict groups match `app/conn_timeline.py`.

## Review Focus
1. Sparse rows never render "undefined", "NaN" or empty sentences.
2. A traffic log the rule accepted but a security profile blocked (`utmaction`) says so.
3. Hostile field values stay inert.
4. The wording follows the log type that was searched, not the current dropdown.
5. One result, or the first/last result: the matching button is disabled.

### Task 1: Wording and tab content
**Files:** Create `app/static/js/log_detail.js`, `tests/js/render_log_detail.js`, `tests/test_log_detail.py`
**Produces:** `describeEntry(row, logtype) -> {tone, label, sentence, facts}`;
`detailTabHtml(tab, row, logtype) -> string` for tabs `summary|who|traffic|rule|all`.
- [ ] Failing tests: verdicts, sentences per log type, review focus 1-3
- [ ] Implement, run `uv run pytest tests/test_log_detail.py -q`, commit

### Task 2: Pop-up and table wiring
**Files:** Modify `log_detail.js`, `log_search.js`, `log_search.html`, `style.css`
**Produces:** `openLogDetail(rows, index, logtype, onClose(lastIndex))`, `closeLogDetail()`
- [ ] Failing tests: step bounds, keys, close returns index (review focus 4-5)
- [ ] Implement, run tests, check in demo mode in a browser, commit

### Task 3: Help, docs, graphify, review, PR, merge, container
- [ ] `help.js` Log Search section, `README.md`; `graphify update .`
- [ ] `uv run ruff check . && uv run pytest -q`; review the branch
- [ ] Push `development`, open PR, merge to `main`, rebuild the 4tlog container
