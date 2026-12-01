"""Read-only lookup tools for VARDR's brain.

The local model picks a tool and its arguments; this module validates the call, runs it
against the SQLite store and returns EVIDENCE: small, citable facts with a link to the
console page that shows them. Answers will later have to cite this evidence, and citations
that point at nothing are flagged as hallucinations.

Safety:
  - read-only: no tool writes (a test checks conn.total_changes)
  - the model's arguments are untrusted input: unknown tools/arguments, wrong types,
    out-of-range numbers and malformed ids are refused with readable errors (for one retry)
  - log-derived text goes through clean() (control characters stripped, length capped)
  - every result is capped at MAX_EVIDENCE items so a 3B model's small context isn't flooded
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

from soc.agent.insights import ENTITY_TYPES, alert_data, parse_any_time, pivot, plain_summary
from soc.agent.store import (
    ALERT_RETENTION_DAYS,
    get_alerts,
    get_incident,
    get_proposals,
    latest_alerts,
    latest_assessment,
    list_incidents,
    query_incidents,
    recent_alerts,
    wazuh_ts,
)
from soc.ai.assistant import clean

MAX_EVIDENCE = 12
PRIORITIES = ("critical", "high", "medium", "low")
MAX_HOURS = 24 * ALERT_RETENTION_DAYS
INCIDENT_ID = re.compile(r"^INC-[0-9a-f]{8}$")


# ---------- results ----------

@dataclass(frozen=True)
class Evidence:
    kind: str    # incident | proposal | assessment | alert | entity
    ref: str     # stable id: INC-…, alert id, proposal:N, ip:1.2.3.4
    text: str    # one cleaned line (log-derived parts are untrusted)
    url: str     # console page that shows it


@dataclass
class ToolResult:
    tool: str
    args: dict
    evidence: list[Evidence] = field(default_factory=list)
    note: str = ""                                   # one-line summary of what was found
    errors: list[str] = field(default_factory=list)  # bad call or unknown id: nothing ran / nothing found


# ---------- the menu ----------

@dataclass(frozen=True)
class Param:
    type: str                       # "str" | "int"
    description: str
    default: object = None
    required: bool = False
    enum: tuple[str, ...] | None = None
    min: int | None = None
    max: int | None = None
    max_len: int = 200
    pattern: re.Pattern | None = None


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    params: dict[str, Param]
    fn: Callable[..., ToolResult]


def _hours(default: int) -> Param:
    return Param("int", f"look back this many HOURS (1-{MAX_HOURS}; a day = 24, a week = 168)",
                 default=default, min=1, max=MAX_HOURS)


# ---------- argument validation ----------

def validate_call(name: str, args: object) -> tuple[dict, list[str]]:
    """Untrusted tool call -> (arguments with defaults applied, []) or ({}, [errors])."""
    spec = TOOLS.get(name)
    if spec is None:
        return {}, [f"unknown tool {clean(name, 40)!r}; choose one of {sorted(TOOLS)}"]
    if not isinstance(args, dict):
        return {}, ["arguments must be a JSON object"]
    errors = [f"unknown argument {clean(k, 40)!r} for {name}" for k in args if k not in spec.params]
    out: dict = {}
    for pname, p in spec.params.items():
        if pname not in args or args[pname] is None:
            if p.required:
                errors.append(f"{pname} is required")
            elif p.default is not None:
                out[pname] = p.default
            continue
        value = args[pname]
        if p.type == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                errors.append(f"{pname} must be an integer")
            elif (p.min is not None and value < p.min) or (p.max is not None and value > p.max):
                errors.append(f"{pname} must be between {p.min} and {p.max}")
            else:
                out[pname] = value
        else:
            if not isinstance(value, str):
                errors.append(f"{pname} must be a string")
            elif len(value) > p.max_len:
                errors.append(f"{pname} is too long (max {p.max_len} characters)")
            elif p.enum and value not in p.enum:
                errors.append(f"{pname} must be one of {list(p.enum)}")
            elif p.pattern and not p.pattern.match(value):
                errors.append(f"{pname} has the wrong format")
            else:
                out[pname] = value.strip()
    return (out, []) if not errors else ({}, errors)


def run_tool(conn: sqlite3.Connection, name: str, args: object) -> ToolResult:
    """Validate, then run. Never raises on bad model input: problems come back as errors."""
    clean_args, errors = validate_call(name, args)
    if errors:
        return ToolResult(clean(name, 40), args if isinstance(args, dict) else {}, errors=errors)
    result = TOOLS[name].fn(conn, **clean_args)
    result.evidence = result.evidence[:MAX_EVIDENCE]
    return result


# ---------- evidence builders ----------

def lookup_evidence(result: ToolResult) -> Evidence:
    """The lookup itself as citable evidence: 'looked, found 0' is a fact a SOC answer must be able to cite."""
    args = ", ".join(f"{k}={clean(v, 60)}" for k, v in result.args.items())
    a = result.args
    url = {"overview": "/", "find_incidents": "/queue",
           "search_alerts": "/alerts?" + urlencode({"q": a.get("query", "")}) if a.get("query") else "/alerts",
           "incident_detail": f"/incident/{a.get('incident_id', '')}",
           "entity_lookup": _entity_url(a.get("type", ""), a.get("value", ""))}.get(result.tool, "/")
    return Evidence("lookup", f"{result.tool}({args})", f"{result.tool}({args}): {clean(result.note, 200)}", url)


def _cutoff(hours: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(hours=hours)


def _short(ts: str) -> str:
    return ts[:16].replace("T", " ")


def _incident_ev(inc) -> Evidence:
    extra = ""
    if inc["verdict"]:
        extra += f", verdict {inc['verdict']}"
    if inc["assignee"]:
        extra += f", assigned to {clean(inc['assignee'], 40)}"
    text = (f"{inc['id']} [{inc['priority']}, {inc['status']}{extra}] {clean(inc['title'])} "
            f"(last seen {_short(inc['last_seen'])} UTC)")
    return Evidence("incident", inc["id"], text, f"/incident/{inc['id']}")


def _alert_ev(row) -> Evidence:
    parts = [f"{_short(row['timestamp'])} UTC [{row['priority']}] rule {clean(row['rule_id'], 20)}: "
             f"{clean(row['description'], 120)}", f"host {clean(row['agent_name'], 60)}"]
    if row["user"]:
        parts.append(f"user {clean(row['user'], 60)}")
    if row["src_ip"]:
        parts.append(f"ip {clean(row['src_ip'], 60)}")
    return Evidence("alert", row["id"], " | ".join(parts), "/alerts?" + urlencode({"q": row["id"]}))


def _entity_url(etype: str, value: str) -> str:
    return "/entity?" + urlencode({"type": etype, "value": value})


# ---------- the tools ----------

def overview(conn: sqlite3.Connection, hours: int) -> ToolResult:
    alerts = recent_alerts(conn, hours=hours)
    by_prio = Counter(r["priority"] for r in alerts)
    open_incs = list_incidents(conn, status="open")
    pending = conn.execute(
        "SELECT COUNT(*) FROM proposals p JOIN incidents i ON i.id = p.incident_id "
        "WHERE p.status = 'proposed' AND i.status = 'open'").fetchone()[0]
    mix = ", ".join(f"{p} {by_prio[p]}" for p in PRIORITIES if by_prio[p]) or "none"
    note = (f"{len(alerts)} alerts in the last {hours} h ({mix}); {len(open_incs)} open incident"
            f"{'s' if len(open_incs) != 1 else ''}; {pending} pending approval{'s' if pending != 1 else ''}")
    return ToolResult("overview", {"hours": hours}, [_incident_ev(i) for i in open_incs], note)


def find_incidents(conn: sqlite3.Connection, status: str, priority: str | None = None,
                   query: str | None = None, hours: int | None = None) -> ToolResult:
    rows = query_incidents(conn, status=None if status == "any" else status, priority=priority, q=query)
    if hours:
        cutoff = _cutoff(hours)
        rows = [r for r in rows if parse_any_time(r["last_seen"]) >= cutoff]
    args = {k: v for k, v in {"status": status, "priority": priority, "query": query, "hours": hours}.items() if v}
    note = f"{len(rows)} incident{'s' if len(rows) != 1 else ''} matched"
    if len(rows) > MAX_EVIDENCE:
        note += f" (showing the {MAX_EVIDENCE} most urgent)"
    return ToolResult("find_incidents", args, [_incident_ev(r) for r in rows], note)


def incident_detail(conn: sqlite3.Connection, incident_id: str) -> ToolResult:
    args = {"incident_id": incident_id}
    inc = get_incident(conn, incident_id)
    if inc is None:
        return ToolResult("incident_detail", args, errors=[f"incident {incident_id} not found"])
    alert_rows = get_alerts(conn, json.loads(inc["alert_ids"]))
    head = _incident_ev(inc)
    ev = [Evidence("incident", head.ref, f"{head.text}. {clean(plain_summary(inc, alert_rows), 400)}", head.url)]
    for p in get_proposals(conn, incident_id):
        who = "AI agent" if p["source"] == "agent" else "rule " + clean(p["rule"], 40)
        ev.append(Evidence("proposal", f"proposal:{p['id']}",
                           f"{p['action']} {clean(p['target'], 80)} [{p['status']}, {p['priority']}] "
                           f"proposed by {who}: {clean(p['reason'], 160)}", head.url))
    assessment = latest_assessment(conn, incident_id)
    if assessment:
        ev.append(Evidence("assessment", f"assessment:{assessment['id']}",
                           f"responder agent ({assessment['confidence']} confidence): "
                           f"{clean(assessment['assessment'], 300)}", head.url + "#agent"))
    ev += [_alert_ev(r) for r in sorted(alert_rows, key=lambda r: r["timestamp"], reverse=True)]
    return ToolResult("incident_detail", args, ev, f"{len(alert_rows)} stored alert(s) in this incident")


def entity_lookup(conn: sqlite3.Connection, type: str, value: str) -> ToolResult:  # `type`: the tool's arg name
    args = {"type": type, "value": value}
    result = pivot(type, value, recent_alerts(conn, hours=MAX_HOURS), list_incidents(conn, status=None))
    if not result.alerts and not result.incidents:
        return ToolResult("entity_lookup", args,
                          note=f"no stored alerts or incidents mention {type} {clean(value, 80)} "
                               f"(alerts are kept {ALERT_RETENTION_DAYS} days)")
    label = ENTITY_TYPES[type][0]
    scope = next((alert_data(r).get("src_ip_scope") for r in result.alerts if type == "ip"), None)
    first, last = (result.alerts[0]["timestamp"], result.alerts[-1]["timestamp"]) if result.alerts else ("", "")
    text = f"{label} {clean(value, 80)}" + (f" ({scope} address)" if scope else "")
    if result.alerts:
        text += f": {len(result.alerts)} alerts, first {_short(first)}, last {_short(last)} UTC"
    else:
        text += f": no stored alerts (older than the {ALERT_RETENTION_DAYS}-day retention), known from incidents"
    seen_with = [f"{e.label.lower()} {clean(e.value, 40)}" for ents in result.related.values() for e in ents[:2]]
    if seen_with:
        text += "; seen with " + ", ".join(seen_with[:4])
    ev = [Evidence("entity", f"{type}:{clean(value, 80)}", text, _entity_url(type, value))]
    ev += [_incident_ev(i) for i in result.incidents]
    ev += [_alert_ev(r) for r in reversed(result.alerts)]
    return ToolResult("entity_lookup", args, ev,
                      f"{len(result.incidents)} incident(s), {len(result.alerts)} alert(s) involve it")


def search_alerts(conn: sqlite3.Connection, hours: int, limit: int, query: str | None = None,
                  priority: str | None = None) -> ToolResult:
    rows = latest_alerts(conn, limit=limit, priority=priority, q=query, since=wazuh_ts(_cutoff(hours)))
    args = {k: v for k, v in {"query": query, "priority": priority, "hours": hours, "limit": limit}.items() if v}
    return ToolResult("search_alerts", args, [_alert_ev(r) for r in rows],
                      f"{len(rows)} alert{'s' if len(rows) != 1 else ''} matched (newest first)")


TOOLS: dict[str, ToolSpec] = {s.name: s for s in [
    ToolSpec("overview", "What is going on: alert counts by priority, open incidents and pending approvals "
             "for a time window. Use for 'what happened overnight?' or 'status report'.",
             {"hours": _hours(24)}, overview),
    ToolSpec("find_incidents", "List incidents filtered by status, priority, a text search in the title, "
             "and how recently they were active.",
             {"status": Param("str", "open, closed or any", default="open", enum=("open", "closed", "any")),
              "priority": Param("str", "only this priority", enum=PRIORITIES),
              "query": Param("str", "text to search in titles and ids", max_len=100),
              "hours": Param("int", f"only incidents active in the last N hours (1-{MAX_HOURS})",
                             min=1, max=MAX_HOURS)},
             find_incidents),
    ToolSpec("incident_detail", "Everything about one incident: plain-English summary, proposed actions and "
             "their status, the responder agent's assessment, and its alerts.",
             {"incident_id": Param("str", "incident id like INC-1a2b3c4d", required=True, max_len=12,
                                   pattern=INCIDENT_ID)},
             incident_detail),
    ToolSpec("entity_lookup", "Everything stored about one user, IP, host, process or MITRE technique: "
             "how often it appears, its incidents, its alerts and what it was seen with.",
             {"type": Param("str", "entity type", required=True, enum=tuple(ENTITY_TYPES)),
              "value": Param("str", "exact value, e.g. 203.0.113.7 or admin", required=True)},
             entity_lookup),
    ToolSpec("search_alerts", "Search individual alerts by text (description, user, IP, host, rule id) and "
             "priority, newest first.",
             {"query": Param("str", "text to search for", max_len=100),
              "priority": Param("str", "only this priority", enum=PRIORITIES),
              "hours": _hours(24),
              "limit": Param("int", "max alerts (1-50)", default=10, min=1, max=50)},
             search_alerts),
]}
