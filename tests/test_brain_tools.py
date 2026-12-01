"""VARDR brain, step 1: read-only lookup tools that return citable evidence."""

import pytest

from conftest import ATTACKER, add_alert
from soc.brain.tools import MAX_EVIDENCE, TOOLS, run_tool, validate_call


def refs(result):
    return [e.ref for e in result.evidence]


# ---------- the menu ----------

def test_registry_lists_five_described_tools():
    assert set(TOOLS) == {"overview", "find_incidents", "incident_detail", "entity_lookup", "search_alerts"}
    for spec in TOOLS.values():
        assert len(spec.description) > 20
        for p in spec.params.values():
            assert p.type in ("str", "int")


# ---------- argument validation: the model's arguments are untrusted input ----------

def test_defaults_are_applied():
    args, errors = validate_call("overview", {})
    assert errors == [] and args == {"hours": 24}


@pytest.mark.parametrize("name, args, needle", [
    ("format_disk", {}, "unknown tool"),
    ("overview", {"hours": 24, "sql": "DROP TABLE x"}, "unknown argument"),
    ("overview", {"hours": "24"}, "must be an integer"),
    ("overview", {"hours": True}, "must be an integer"),
    ("overview", {"hours": 100000}, "between"),
    ("find_incidents", {"priority": "urgent"}, "one of"),
    ("incident_detail", {}, "required"),
    ("incident_detail", {"incident_id": "INC-1';--abc"}, "format"),   # right length, wrong shape
    ("incident_detail", {"incident_id": "INC-1' OR '1'='1"}, "too long"),
    ("entity_lookup", {"type": "ip", "value": "x" * 500}, "too long"),
])
def test_bad_calls_are_refused_with_readable_errors(name, args, needle):
    _, errors = validate_call(name, args)
    assert errors and needle in " ".join(errors)


def test_run_tool_reports_errors_instead_of_raising(brain_db):
    conn, _, _ = brain_db
    result = run_tool(conn, "incident_detail", {"incident_id": "nope"})
    assert result.errors and result.evidence == []


# ---------- the tools ----------

def test_overview_counts_the_window_and_lists_open_incidents(brain_db):
    conn, brute, old = brain_db
    r = run_tool(conn, "overview", {"hours": 24})
    assert brute in refs(r) and old not in refs(r)       # closed incident isn't "open work"
    assert "3 alerts" in r.note                           # a3 is 30 h old: outside the window
    assert "1 pending approval" in r.note


def test_find_incidents_filters(brain_db):
    conn, brute, old = brain_db
    assert refs(run_tool(conn, "find_incidents", {"status": "any"})) == [brute, old]
    assert refs(run_tool(conn, "find_incidents", {"status": "closed"})) == [old]
    assert refs(run_tool(conn, "find_incidents", {"status": "any", "query": "brute"})) == [brute]
    assert refs(run_tool(conn, "find_incidents", {"status": "any", "hours": 12})) == [brute]


def test_incident_detail_cites_incident_and_proposals(brain_db):
    conn, brute, _ = brain_db
    r = run_tool(conn, "incident_detail", {"incident_id": brute})
    kinds = {e.kind for e in r.evidence}
    assert {"incident", "proposal"} <= kinds
    prop = next(e for e in r.evidence if e.kind == "proposal")
    assert "block_ip" in prop.text and "proposed" in prop.text and prop.url == f"/incident/{brute}"


def test_incident_detail_unknown_id(brain_db):
    conn, _, _ = brain_db
    r = run_tool(conn, "incident_detail", {"incident_id": "INC-00000000"})
    assert r.errors and "not found" in r.errors[0]


def test_entity_lookup_pivots_to_incidents_and_alerts(brain_db):
    conn, brute, _ = brain_db
    r = run_tool(conn, "entity_lookup", {"type": "ip", "value": ATTACKER})
    assert r.evidence[0].kind == "entity" and r.evidence[0].url == f"/entity?type=ip&value={ATTACKER}"
    assert "public" in r.evidence[0].text and "2 alerts" in r.evidence[0].text
    assert brute in refs(r) and {"a1", "a2"} <= set(refs(r))


def test_entity_lookup_unknown_entity_says_so(brain_db):
    conn, _, _ = brain_db
    r = run_tool(conn, "entity_lookup", {"type": "user", "value": "nobody"})
    assert r.evidence == [] and "no stored alerts" in r.note


def test_search_alerts_newest_first_within_window(brain_db):
    conn, _, _ = brain_db
    assert refs(run_tool(conn, "search_alerts", {"query": "web01"})) == ["a2", "a1"]
    assert refs(run_tool(conn, "search_alerts", {"query": "web01", "hours": 48})) == ["a2", "a1", "a3"]
    assert refs(run_tool(conn, "search_alerts", {"priority": "medium"})) == ["a4"]


# ---------- safety ----------

def test_log_text_is_cleaned_in_evidence(brain_db):
    conn, _, _ = brain_db
    text = run_tool(conn, "search_alerts", {"query": "Weird"}).evidence[0].text
    assert "\x1b" not in text and "red" in text


def test_evidence_is_capped(brain_db):
    conn, _, _ = brain_db
    for i in range(MAX_EVIDENCE + 5):
        add_alert(conn, f"n{i}", 0.5, "low", "noise", "web01")
    assert len(run_tool(conn, "search_alerts", {"query": "noise", "limit": 50}).evidence) == MAX_EVIDENCE


def test_tools_never_write(brain_db):
    conn, brute, _ = brain_db
    before = conn.total_changes
    for name, args in [("overview", {}), ("find_incidents", {"status": "any"}),
                       ("incident_detail", {"incident_id": brute}), ("entity_lookup", {"type": "ip", "value": ATTACKER}),
                       ("search_alerts", {"query": "a"})]:
        assert not run_tool(conn, name, args).errors
    assert conn.total_changes == before


def test_entity_known_only_from_incidents_says_alerts_were_pruned(brain_db):
    conn, brute, _ = brain_db
    with conn:
        conn.execute("DELETE FROM alerts WHERE src_ip = ?", (ATTACKER,))   # as if pruned by retention
    r = run_tool(conn, "entity_lookup", {"type": "ip", "value": ATTACKER})
    assert "retention" in r.evidence[0].text and brute in refs(r)


def test_alert_evidence_link_finds_the_alert_in_the_feed(brain_db):
    from urllib.parse import parse_qs, urlsplit

    from soc.agent.store import latest_alerts
    conn, _, _ = brain_db
    ev = run_tool(conn, "search_alerts", {"query": "Weird"}).evidence[0]
    q = parse_qs(urlsplit(ev.url).query)["q"][0]
    assert [r["id"] for r in latest_alerts(conn, q=q)] == [ev.ref]
