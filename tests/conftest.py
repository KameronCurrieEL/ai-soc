"""Shared test fixtures."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from soc.agent.incidents import Incident
from soc.agent.store import connect, save_incidents, wazuh_ts
from soc.decision.models import Proposal

ATTACKER = "203.0.113.7"   # RFC 5737 documentation range: never a real third party


def ago(hours: float) -> str:
    return wazuh_ts(datetime.now(timezone.utc) - timedelta(hours=hours))


def add_alert(conn, aid, hours_ago, priority, desc, host, user=None, ip=None, rule="60122"):
    data = {"id": aid, "timestamp": ago(hours_ago), "rule_id": rule, "description": desc, "agent_name": host,
            "user": user, "src_ip": ip, "src_ip_scope": "public" if ip == ATTACKER else "private",
            "mitre_ids": ["T1110"], "details": {}}
    with conn:
        conn.execute("INSERT INTO alerts (id, timestamp, source, rule_id, priority, description, agent_name, user,"
                     " src_ip, sensor, data, decision) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                     (aid, data["timestamp"], "windows_event", rule, priority, desc, host, user, ip, "wazuh-lab",
                      json.dumps(data), "{}"))


@pytest.fixture
def brain_db(tmp_path):
    """Public-IP brute force (open, pending block), an older closed incident, an alert with an escape sequence."""
    conn = connect(tmp_path / "soc.db")
    add_alert(conn, "a1", 2, "high", "Logon failure", "web01", "admin", ATTACKER)
    add_alert(conn, "a2", 1, "high", "Logon failure", "web01", "admin", ATTACKER)
    add_alert(conn, "a3", 30, "low", "Service started", "web01", "svc", "10.0.0.5", rule="7045")
    add_alert(conn, "a4", 3, "medium", "Weird \x1b[31mred\x1b[0m text", "db02", "bob", "10.0.0.9")
    brute = Incident(f"brute_force|{ATTACKER}@web01", "Brute force from 203.0.113.7", "high", ago(2), ago(1),
                     ["a1", "a2"], [Proposal("block_ip", ATTACKER, "high", "brute_force", "20 failures")], [], [])
    old = Incident("new_service|svc@web01", "New service on web01", "low", ago(30), ago(30),
                   ["a3"], [], [], [])
    save_incidents(conn, [brute, old])
    with conn:
        conn.execute("UPDATE incidents SET status='closed', verdict='benign' WHERE id=?", (old.id,))
    return conn, brute.id, old.id
