"""Unit tests for the SPL allowlist validator and parameter validation."""
from datetime import datetime, timezone

import pytest

import security as sec

ALLOWED = frozenset({"cyberlab"})


def ok(q):
    return sec.validate_spl(q, ALLOWED, "cyberlab")


def rejected(q):
    with pytest.raises(sec.SPLValidationError) as e:
        sec.validate_spl(q, ALLOWED, "cyberlab")
    return e.value.code


# ---- accepted -------------------------------------------------------------
@pytest.mark.parametrize("q", [
    "index=cyberlab sourcetype=linux_secure action=failure | stats count by src | sort - count | head 5",
    'index="cyberlab" | head 1',
    "index::cyberlab | stats count",
    "index IN (cyberlab) | stats count",
    "| tstats count where index=cyberlab by sourcetype",
    "| makeresults | eval x=1",
    "index=cyberlab | eval a=\"|\" | table a",
    'index=cyberlab "index=main | delete" | stats count',
    "index=cyberlab [search sourcetype=linux_secure action=failure | fields src] | stats count by src_ip",
    "index=cyberlab | stats latest(_time) as latest | where latest>0",
    "index=cyberlab | rex field=_raw \"from (?<ip>[\\d.]+)\" | stats count by ip",
    "index=cyberlab | transaction src maxspan=10m | table src duration",
    "search index=cyberlab | timechart span=1h count by sourcetype",
])
def test_accepts_read_only_queries(q):
    v = ok(q)
    assert v.spl.startswith(("search ", "|"))
    assert v.indexes <= {"cyberlab"}


def test_auto_scopes_index():
    v = ok("sourcetype=linux_secure | stats count")
    assert v.auto_scoped and v.spl == "search index=cyberlab sourcetype=linux_secure | stats count"


# ---- rejected -------------------------------------------------------------
@pytest.mark.parametrize("q,code", [
    ("index=main | stats count", "index_not_allowed"),
    ("index=_internal", "index_not_allowed"),
    ("index=* | stats count", "index_wildcard"),
    ("index=cyber* | stats count", "index_wildcard"),
    ("index IN (cyberlab, main)", "index_not_allowed"),
    ("index=(main) | stats count", "index_invalid"),
    ("index=cyberlab | search index!=cyberlab", "index_negation"),
    ("index=cyberlab [search index=main | fields src]", "index_not_allowed"),
    ("index=cyberlab | append [search index=_audit]", "index_not_allowed"),
    ("| tstats count by index", "index_required"),
    ("| search sourcetype=x", "index_required"),
])
def test_rejects_index_escapes(q, code):
    assert rejected(q) == code


@pytest.mark.parametrize("cmd", [
    "delete", "collect index=cyberlab", "outputlookup x.csv", "outputcsv x", "sendemail to=a@b.c", "script python x",
    "map search=\"search index=main\"", "lookup users user", "inputlookup x.csv", "sendalert x", "dump basefilename=x",
    "mcollect index=x", "tscollect", "loadjob 123", "savedsearch foo", "rest /services", "run x",
])
def test_rejects_dangerous_commands(cmd):
    assert rejected(f"index=cyberlab | {cmd}") == "command_prohibited"


@pytest.mark.parametrize("q", ["| rest /services/server/info", "| inputlookup passwords.csv", "| dbinspect index=cyberlab", "| loadjob x"])
def test_rejects_dangerous_generating_commands(q):
    assert rejected(q) in ("command_prohibited", "command_not_allowed")


def test_unknown_commands_fail_closed():
    assert rejected("index=cyberlab | frobnicate") == "command_not_allowed"
    assert rejected("index=cyberlab | extract reload=true") == "command_not_allowed"


@pytest.mark.parametrize("q,code", [
    ("index=cyberlab earliest=0 | stats count", "inline_time_modifier"),
    ("index=cyberlab latest=now", "inline_time_modifier"),
    ("index=cyberlab _index_earliest=-10y", "inline_time_modifier"),
    ("index=cyberlab [search earliest=-5y sourcetype=x | fields src]", "inline_time_modifier"),
    ("index=cyberlab | `evil_macro`", "macro_not_allowed"),
    ('index=cyberlab "unterminated', "unterminated_quote"),
    ("index=cyberlab [search sourcetype=x", "unbalanced_brackets"),
    ("index=cyberlab || stats count", "empty_command"),
    ("index=cyberlab |", "empty_command"),
    ("", "empty_query"),
    ("index=cyberlab \x00", "control_characters"),
    ("index=cyberlab " + "a" * 5000, "query_too_long"),
    ("index=cyberlab [search [search [search x]]]", "subsearch_depth"),
])
def test_rejects_malformed_and_bypass_attempts(q, code):
    assert rejected(q) == code


def test_pipe_inside_quotes_is_not_a_command():
    v = ok('index=cyberlab "| delete" | stats count')
    assert v.commands == ["search", "stats"]


def test_too_many_commands():
    assert rejected("index=cyberlab " + "| head 1 " * 30) == "too_many_commands"


# ---- time handling ------------------------------------------------------------
NOW = datetime(2026, 11, 28, 12, 30, tzinfo=timezone.utc)


@pytest.mark.parametrize("v,expected", [
    ("now", NOW),
    ("-24h", datetime(2026, 11, 27, 12, 30, tzinfo=timezone.utc)),
    ("-7d@d", datetime(2026, 11, 21, tzinfo=timezone.utc)),
    ("@d", datetime(2026, 11, 28, tzinfo=timezone.utc)),
    ("2026-11-20T00:00:00Z", datetime(2026, 11, 20, tzinfo=timezone.utc)),
    ("2026-11-20", datetime(2026, 11, 20, tzinfo=timezone.utc)),
    ("1795219200", datetime(2026, 11, 21, tzinfo=timezone.utc)),
])
def test_parse_time(v, expected):
    assert sec.parse_time(v, NOW) == expected


@pytest.mark.parametrize("e,l,code", [
    ("-500d", "now", "time_window_exceeded"),
    ("now", "-1d", "invalid_time_range"),
    ("yesterday", "now", "invalid_time"),
    ("-1d; | delete", "now", "invalid_time"),
])
def test_time_range_rejections(e, l, code):
    with pytest.raises(sec.SPLValidationError) as ex:
        sec.resolve_time_range(e, l, 400, NOW)
    assert ex.value.code == code


# ---- parameters & output ---------------------------------------------------------
@pytest.mark.parametrize("bad", ['linux_secure" | delete', "a b", "", "x" * 101, "../etc", "st`x`"])
def test_validate_name_rejects(bad):
    with pytest.raises(sec.SPLValidationError):
        sec.validate_name(bad, "sourcetype")


def test_validate_name_accepts():
    assert sec.validate_name("cyberlab:firewall", "sourcetype") == "cyberlab:firewall"


@pytest.mark.parametrize("v", [0, 501, -1, True, "10", 1.5])
def test_clamp_int(v):
    with pytest.raises(sec.SPLValidationError):
        sec.clamp_int(v, 1, 500, "max_results")


def test_sanitize_value_truncates_and_strips_controls():
    s = sec.sanitize_value("a\x00b\x1bc" + "x" * 50, 10)
    assert "\x00" not in s and "\x1b" not in s and "truncated" in s
