"""SPL validation and input sanitisation for the Splunk MCP server.

Security model
--------------
The LLM and everything stored in Splunk are untrusted. Every SPL string is
validated here *before* it reaches Splunk. The validator is allowlist based:

* The query is tokenised (quotes, backticks and subsearch brackets are
  respected) and split into pipeline segments.
* Every command in every segment - including inside subsearches, which are
  validated recursively - must appear in ``ALLOWED_COMMANDS`` (or
  ``ALLOWED_GENERATING_COMMANDS`` for a leading ``| command``). Anything not
  listed is rejected, so new or unknown commands fail closed.
* Macros (backticks) are rejected because they can expand to arbitrary SPL.
* Every ``index=`` / ``index IN (...)`` reference must name an allowed index
  (no wildcards). Queries with no index reference are scoped automatically.
* Inline time modifiers (``earliest=``, ``latest=`` ...) are rejected in
  search clauses so the server-enforced time window cannot be bypassed.
* Size, length and nesting limits are applied.

This is defence in depth: the Splunk service account is additionally
restricted by RBAC (role_cyberlab_mcp) to the lab index and has no write,
admin, or lookup-output capabilities.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

MAX_QUERY_LENGTH = 4000
MAX_SUBSEARCH_DEPTH = 2
MAX_PIPELINE_SEGMENTS = 25

# Read-only, side-effect-free SPL commands the model may use after a pipe.
ALLOWED_COMMANDS: frozenset[str] = frozenset(
    {
        "search", "where", "eval", "stats", "eventstats", "streamstats",
        "timechart", "chart", "table", "fields", "rename", "sort", "head",
        "tail", "dedup", "rex", "regex", "top", "rare", "bin", "bucket",
        "transaction", "fillnull", "makemv", "mvexpand", "mvcombine", "nomv",
        "spath", "convert", "reverse", "uniq", "addtotals", "addinfo",
        "fieldsummary", "xyseries", "untable", "strcat", "accum", "delta",
        "autoregress", "contingency", "cluster", "kmeans", "anomalydetection",
        "join", "append", "appendcols", "union", "format", "return", "iplocation",
        "eventcount", "tstats", "metadata", "foreach", "timewrap", "predict",
        "outlier",
    }
)

# Commands allowed at the very start of a query ("| cmd ...").
ALLOWED_GENERATING_COMMANDS: frozenset[str] = frozenset(
    {"tstats", "metadata", "eventcount", "search", "makeresults"}
)

# Commands that must never run. They are already excluded by the allowlist;
# this list only exists to produce clearer error messages and for tests.
KNOWN_DANGEROUS_COMMANDS: frozenset[str] = frozenset(
    {
        "delete", "collect", "mcollect", "meventcollect", "tscollect",
        "outputlookup", "outputcsv", "outputtext", "sendemail", "sendalert",
        "script", "run", "rest", "map", "inputlookup", "inputcsv", "lookup",
        "loadjob", "savedsearch", "dbinspect", "crawl", "dump", "summaryindex",
        "sistats", "sichart", "sitimechart", "sitop", "sirare", "localop",
        "redistribute", "sendtohttp", "fit", "apply", "history", "audit",
        "datamodel", "from", "pivot", "walklex", "typeahead", "makejson",
    }
)

# Commands whose arguments are search clauses (where index= / earliest= matter).
_SEARCH_CLAUSE_COMMANDS = frozenset({"search", "tstats", "metadata", "eventcount"})

_INLINE_TIME_RE = re.compile(
    r"(?<![\w.])(earliest|latest|starttime|endtime|starttimeu|endtimeu|"
    r"_index_earliest|_index_latest|timeformat|startdaysago|enddaysago|"
    r"startminutesago|endminutesago|starthoursago|endhoursago|"
    r"daysago|hoursago|minutesago|searchtimespanhours|searchtimespanminutes|"
    r"searchtimespandays)\s*(=|::)",
    re.IGNORECASE,
)
_INDEX_EQ_RE = re.compile(r"(?<![\w.])index\s*(!=|=|::)\s*(\"[^\"]*\"|'[^']*'|[^\s()\[\]|]+)", re.IGNORECASE)
_INDEX_IN_RE = re.compile(r"(?<![\w.])index\s+in\s*\(([^)]*)\)", re.IGNORECASE)
_INDEX_KEYWORD_RE = re.compile(r"(?<![\w.])index(?![\w.])", re.IGNORECASE)
_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_:.\-]{0,99}$")
_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,99}$")
_COMMAND_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class SPLValidationError(ValueError):
    """Raised when a query is rejected. ``code`` is a stable machine-readable reason."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ValidatedQuery:
    original: str
    spl: str  # the exact string sent to Splunk
    commands: list[str] = field(default_factory=list)
    indexes: set[str] = field(default_factory=set)
    auto_scoped: bool = False


# --------------------------------------------------------------------------
# Tokenisation helpers
# --------------------------------------------------------------------------

def _mask_quoted(text: str) -> str:
    """Return ``text`` with the contents of double-quoted strings replaced by
    spaces (quotes kept) so structural scanning ignores quoted literals.
    Raises on unterminated quotes."""
    out: list[str] = []
    in_q = False
    i = 0
    while i < len(text):
        c = text[i]
        if in_q:
            if c == "\\" and i + 1 < len(text):
                out.append("  ")
                i += 2
                continue
            if c == '"':
                in_q = False
                out.append('"')
            else:
                out.append(" ")
        else:
            if c == '"':
                in_q = True
            out.append(c)
        i += 1
    if in_q:
        raise SPLValidationError("unterminated_quote", "Query has an unterminated double quote.")
    return "".join(out)


def _split_top_level(text: str, masked: str) -> tuple[list[str], list[tuple[int, int]]]:
    """Split on top-level pipes. Returns segments and the spans of top-level
    subsearches ``[...]`` (relative to ``text``)."""
    segments: list[str] = []
    subsearches: list[tuple[int, int]] = []
    depth = 0
    start = 0
    sub_start = -1
    for i, c in enumerate(masked):
        if c == "[":
            if depth == 0:
                sub_start = i
            depth += 1
        elif c == "]":
            depth -= 1
            if depth < 0:
                raise SPLValidationError("unbalanced_brackets", "Unbalanced ']' in query.")
            if depth == 0:
                subsearches.append((sub_start + 1, i))
        elif c == "|" and depth == 0:
            segments.append(text[start:i])
            start = i + 1
    if depth != 0:
        raise SPLValidationError("unbalanced_brackets", "Unbalanced '[' in query.")
    segments.append(text[start:])
    return segments, subsearches


def _strip_subsearches(masked: str) -> str:
    """Blank out bracketed subsearch content (already validated separately)."""
    out = []
    depth = 0
    for c in masked:
        if c == "[":
            depth += 1
            out.append(" ")
        elif c == "]":
            depth -= 1
            out.append(" ")
        else:
            out.append(" " if depth else c)
    return "".join(out)


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------

def _check_indexes(clause_masked: str, clause_raw: str, allowed: frozenset[str], found: set[str]) -> None:
    """Find index references in a search clause. ``clause_masked`` has quoted
    text and subsearches blanked out; ``clause_raw`` is the original text with
    identical character offsets (used to read quoted index names)."""
    for m in _INDEX_EQ_RE.finditer(clause_masked):
        op = m.group(1)
        raw_val = clause_raw[m.start(2) : m.end(2)].strip().strip("\"'")
        if op == "!=":
            raise SPLValidationError("index_negation", "Negated index filters (index!=) are not permitted; name the index explicitly.")
        _assert_index(raw_val, allowed)
        found.add(raw_val.lower())
    for m in _INDEX_IN_RE.finditer(clause_masked):
        raw_list = clause_raw[m.start(1) : m.end(1)]
        names = [n.strip().strip("\"'") for n in re.split(r"[\s,]+", raw_list) if n.strip()]
        if not names:
            raise SPLValidationError("index_invalid", "Empty index IN () list.")
        for n in names:
            _assert_index(n, allowed)
            found.add(n.lower())
    # Fail closed: any index-like reference the patterns above did not consume
    # (e.g. "index=(main)", "NOT index ...") is rejected rather than ignored.
    rest = _INDEX_IN_RE.sub(" ", _INDEX_EQ_RE.sub(" ", clause_masked))
    if re.search(r"(?<![\w.])index\s*(=|!=|::|<|>|\bin\b)", rest, re.IGNORECASE):
        raise SPLValidationError("index_invalid", "Unrecognised index reference; use index=<name> or index IN (<names>).")


def _assert_index(name: str, allowed: frozenset[str]) -> None:
    if not name or any(ch in name for ch in "*?%"):
        raise SPLValidationError("index_wildcard", f"Wildcard or empty index references are not permitted ('{name}'). Allowed: {sorted(allowed)}")
    if name.lower() not in allowed:
        raise SPLValidationError("index_not_allowed", f"Index '{name}' is not permitted. Allowed: {sorted(allowed)}")


def _validate(text: str, allowed: frozenset[str], depth: int, found_idx: set[str], cmds: list[str]) -> bool:
    """Validate one (sub)search. Returns True if its leading search clause
    references an index explicitly."""
    if depth > MAX_SUBSEARCH_DEPTH:
        raise SPLValidationError("subsearch_depth", f"Subsearch nesting deeper than {MAX_SUBSEARCH_DEPTH} is not permitted.")
    if "`" in text:
        raise SPLValidationError("macro_not_allowed", "Search macros (backticks) are not permitted.")

    text = text.strip()
    masked = _mask_quoted(text)
    segments, subsearches = _split_top_level(text, masked)
    if len(segments) > MAX_PIPELINE_SEGMENTS:
        raise SPLValidationError("too_many_commands", f"Pipeline has more than {MAX_PIPELINE_SEGMENTS} commands.")

    for s, e in subsearches:
        inner = text[s:e].strip()
        if re.match(r"(?i)^search\s", inner):
            inner = inner[6:].lstrip()
        if not inner:
            raise SPLValidationError("empty_subsearch", "Empty subsearch [].")
        _validate(inner, allowed, depth + 1, found_idx, cmds)

    leading_generating = text.startswith("|")
    if leading_generating:
        if segments[0].strip():
            raise SPLValidationError("parse_error", "Unexpected text before leading pipe.")
        segments = segments[1:]
        if not segments:
            raise SPLValidationError("empty_command", "Query consists only of a pipe.")

    leading_cmd = None
    leading_has_index = False
    for n, seg in enumerate(segments):
        seg_masked = _strip_subsearches(_mask_quoted(seg))
        stripped = seg_masked.strip()
        if not stripped:
            raise SPLValidationError("empty_command", "Empty pipeline segment ('||' or trailing '|').")

        if n == 0 and not leading_generating:
            command = "search"  # implicit search clause
        else:
            first_word = stripped.split(None, 1)[0]
            command = first_word.lower()
            if not _COMMAND_RE.match(command):
                raise SPLValidationError("invalid_command", f"Invalid command token '{first_word[:40]}'.")
            allowed_set = ALLOWED_GENERATING_COMMANDS if (n == 0 and leading_generating) else ALLOWED_COMMANDS
            if command not in allowed_set:
                if command in KNOWN_DANGEROUS_COMMANDS:
                    raise SPLValidationError("command_prohibited", f"Command '{command}' is prohibited (write, admin, external or arbitrary-search capability).")
                raise SPLValidationError("command_not_allowed", f"Command '{command}' is not in the read-only allowlist.")
        if n == 0:
            leading_cmd = command
        cmds.append(command)

        if command in _SEARCH_CLAUSE_COMMANDS:
            if _INLINE_TIME_RE.search(seg_masked):
                raise SPLValidationError("inline_time_modifier", "Inline time modifiers (earliest=, latest=, ...) are not permitted; use the earliest_time/latest_time parameters.")
            idx_local: set[str] = set()
            _check_indexes(seg_masked, seg, allowed, idx_local)
            found_idx |= idx_local
            if n == 0 and idx_local:
                leading_has_index = True

    if leading_generating:
        if leading_cmd in {"tstats", "metadata", "eventcount"} and not leading_has_index:
            raise SPLValidationError("index_required", f"'| {leading_cmd}' must specify index=<name> explicitly. Allowed: {sorted(allowed)}")
        if leading_cmd in {"makeresults"}:
            leading_has_index = True  # reads no indexed data
        if leading_cmd == "search" and not leading_has_index:
            raise SPLValidationError("index_required", "'| search' must specify index=<name> explicitly.")
    return leading_has_index


def validate_spl(query: str, allowed_indexes: frozenset[str] | set[str], default_index: str) -> ValidatedQuery:
    """Validate an LLM-supplied SPL query. Returns the exact SPL to send to
    Splunk, or raises :class:`SPLValidationError`."""
    if not isinstance(query, str):
        raise SPLValidationError("invalid_type", "Query must be a string.")
    q = query.strip()
    if not q:
        raise SPLValidationError("empty_query", "Query is empty.")
    if len(q) > MAX_QUERY_LENGTH:
        raise SPLValidationError("query_too_long", f"Query exceeds {MAX_QUERY_LENGTH} characters.")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", q):
        raise SPLValidationError("control_characters", "Query contains control characters.")
    allowed = frozenset(i.lower() for i in allowed_indexes)
    if default_index.lower() not in allowed:
        raise SPLValidationError("config_error", "Default index is not in the allowed index list.")

    # Normalise a leading 'search' keyword.
    body = q
    if re.match(r"(?i)^search\s", body):
        body = body[6:].lstrip()

    found: set[str] = set()
    cmds: list[str] = []
    has_index = _validate(body, allowed, 0, found, cmds)

    auto = False
    if body.startswith("|"):
        spl = body
    else:
        if not has_index:
            spl = f"search index={default_index} {body}"
            found.add(default_index.lower())
            auto = True
        else:
            spl = f"search {body}"
    return ValidatedQuery(original=query, spl=spl, commands=cmds, indexes=found, auto_scoped=auto)


# --------------------------------------------------------------------------
# Simple parameter validators
# --------------------------------------------------------------------------

def validate_name(value: str, what: str) -> str:
    if not isinstance(value, str) or not _NAME_RE.match(value):
        raise SPLValidationError("invalid_parameter", f"Invalid {what}: must match {_NAME_RE.pattern}")
    return value


def validate_field_name(value: str) -> str:
    if not isinstance(value, str) or not _FIELD_RE.match(value):
        raise SPLValidationError("invalid_parameter", f"Invalid field name: must match {_FIELD_RE.pattern}")
    return value


def clamp_int(value: int, lo: int, hi: int, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SPLValidationError("invalid_parameter", f"{what} must be an integer.")
    if value < lo or value > hi:
        raise SPLValidationError("limit_exceeded", f"{what} must be between {lo} and {hi} (got {value}).")
    return value


# --------------------------------------------------------------------------
# Time range handling (subset of Splunk relative time syntax + ISO 8601)
# --------------------------------------------------------------------------

_REL_RE = re.compile(r"^(?:(?P<sign>[+-])(?P<num>\d{1,6})?(?P<unit>s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|week|weeks|mon|month|months|y|yr|yrs|year|years))?(?:@(?P<snap>s|m|h|d|w|w0|mon|y))?$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def _unit_key(u: str) -> str:
    if u.startswith("mon"):
        return "mon"
    if u in ("m", "min", "mins", "minute", "minutes"):
        return "m"
    return u[0]


def parse_time(value: str, now: datetime | None = None) -> datetime:
    """Parse 'now', relative ('-24h', '-7d@d', '@d'), epoch seconds or ISO 8601."""
    now = now or datetime.now(timezone.utc)
    if not isinstance(value, str) or not value.strip() or len(value) > 40:
        raise SPLValidationError("invalid_time", f"Invalid time value: {value!r}")
    v = value.strip()
    if v.lower() == "now":
        return now
    if re.fullmatch(r"\d{9,11}(\.\d+)?", v):
        return datetime.fromtimestamp(float(v), tz=timezone.utc)
    m = _REL_RE.match(v)
    if m and (m.group("unit") or m.group("snap")):
        t = now
        if m.group("unit"):
            n = int(m.group("num") or 1)
            if m.group("sign") == "+":
                n = -n
            uk = _unit_key(m.group("unit"))
            if uk == "mon":
                t = t - timedelta(days=30 * n)
            elif uk == "y":
                t = t - timedelta(days=365 * n)
            else:
                t = t - timedelta(seconds=n * _UNIT_SECONDS[uk])
        snap = m.group("snap")
        if snap:
            if snap == "s":
                t = t.replace(microsecond=0)
            elif snap == "m":
                t = t.replace(second=0, microsecond=0)
            elif snap == "h":
                t = t.replace(minute=0, second=0, microsecond=0)
            elif snap == "d":
                t = t.replace(hour=0, minute=0, second=0, microsecond=0)
            elif snap in ("w", "w0"):
                t = (t - timedelta(days=(t.weekday() + 1) % 7)).replace(hour=0, minute=0, second=0, microsecond=0)
            elif snap == "mon":
                t = t.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
            elif snap == "y":
                t = t.replace(month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
        return t
    try:
        iso = v.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
    except ValueError:
        raise SPLValidationError("invalid_time", f"Unsupported time format {value!r}. Use 'now', relative (-24h, -7d@d) or ISO 8601 (2026-11-20T00:00:00Z).") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def resolve_time_range(earliest: str, latest: str, max_window_days: int, now: datetime | None = None) -> tuple[float, float]:
    now = now or datetime.now(timezone.utc)
    e = parse_time(earliest, now)
    l = parse_time(latest, now)
    if e >= l:
        raise SPLValidationError("invalid_time_range", f"earliest_time ({e.isoformat()}) must be before latest_time ({l.isoformat()}).")
    if l - e > timedelta(days=max_window_days):
        raise SPLValidationError("time_window_exceeded", f"Time window {(l - e).days} days exceeds the maximum of {max_window_days} days.")
    return e.timestamp(), l.timestamp()


# --------------------------------------------------------------------------
# Output sanitisation
# --------------------------------------------------------------------------

def sanitize_value(value, max_len: int):
    """Truncate oversized values and strip control characters from strings so
    that result data cannot break the JSON/tool framing. Content is otherwise
    returned verbatim and is *never* executed or interpreted by the server."""
    if isinstance(value, list):
        return [sanitize_value(v, max_len) for v in value[:50]]
    if isinstance(value, str):
        v = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
        if len(v) > max_len:
            v = v[:max_len] + f"...[truncated {len(v) - max_len} chars]"
        return v
    return value
