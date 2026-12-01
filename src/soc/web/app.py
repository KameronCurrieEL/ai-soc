"""Local web dashboard over the approval queue (Phase 7b).

A second front end over soc.agent.store / approval / pipeline: no decision logic lives here,
so the browser and the CLI can never disagree about what is allowed.

Security controls (an approval page that can trigger firewall changes is a juicy target):
  - binds 127.0.0.1 only, and rejects requests whose Host isn't localhost (DNS rebinding)
  - CSRF token on every POST (a malicious site can't submit "approve" via your browser)
  - Jinja2 autoescaping for all log-derived text (XSS)
  - CSP + X-Frame-Options DENY (no scripts from elsewhere, no clickjacking via frames)
  - a named human approver on every action; the audit log records it

Run with:  python -m soc.web   (or `make web`) -> http://localhost:8765
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    stream_with_context,
    url_for,
)

from soc.agent import approval, insights, store
from soc.ai import assistant, responder
from soc.enrich import geoip
from soc.parsing.schema import ip_scope
from soc.response.actions import InvalidTarget, plan
from soc.web import auth, charts

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
DEFAULT_PORT = 8765
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _secret_key(db_path: Path | str) -> str:
    """Stable Flask secret so sessions survive restarts (a dedicated server restarts).

    Order: SOC_SECRET_KEY env -> a persisted key file next to the DB (generated once, 0600) ->
    an ephemeral key (tests / read-only FS). The file lives under data/outputs (gitignored).
    """
    env = os.environ.get("SOC_SECRET_KEY")
    if env:
        return env
    try:
        keyfile = Path(db_path).parent / "secret.key"
        if keyfile.exists():
            return keyfile.read_text().strip()
        key = secrets.token_hex(32)
        keyfile.parent.mkdir(parents=True, exist_ok=True)
        keyfile.write_text(key)
        try:
            keyfile.chmod(0o600)
        except OSError:
            pass
        return key
    except (OSError, ValueError):
        return secrets.token_hex(32)   # in-memory DB / no writable dir: ephemeral key


def _extra_allowed_hosts() -> set[str]:
    """Hostnames allowed in the Host header beyond localhost (e.g. a tunnel domain). Comma-separated."""
    raw = os.environ.get("SOC_ALLOWED_HOSTS", "")
    return {h.strip().rsplit(":", 1)[0].strip("[]") for h in raw.split(",") if h.strip()}


def create_app(db_path: Path | str = store.DB_PATH, pipeline_runner=None, llm_factory=None, ai_status=None,
               responder_factory=None) -> Flask:
    """Injectable for tests (no Wazuh or Ollama needed):
    pipeline_runner(conn) -> RunStats; llm_factory() -> chat model with .name and .stream(messages);
    responder_factory() -> model with .name and .complete(system, user, schema); ai_status() -> (ok, label)."""
    llm_factory = llm_factory or _assistant_llm
    responder_factory = responder_factory or _responder_llm
    ai_status = ai_status or _cached_ai_status()
    app = Flask(__name__)
    https = os.environ.get("SOC_HTTPS") == "1"   # set when served over TLS (e.g. behind a tunnel)
    app.config.update(
        SECRET_KEY=_secret_key(db_path),        # stable across restarts so sessions survive (see helper)
        SESSION_COOKIE_HTTPONLY=True,           # JavaScript can't read the session cookie
        SESSION_COOKIE_SAMESITE="Strict",       # browser won't send it on cross-site requests
        SESSION_COOKIE_SECURE=https,            # over HTTPS, never send the cookie on plain HTTP
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,     # reject oversized request bodies
    )
    allowed_hosts = ALLOWED_HOSTS | _extra_allowed_hosts()
    app.jinja_env.filters["fromjson"] = json.loads

    # ---------- per-request plumbing ----------

    def cdb() -> sqlite3.Connection:
        """Control DB (shared): users / auth. This is `db_path` itself."""
        if "cconn" not in g:
            g.cconn = store.connect(db_path)
        return g.cconn

    def db() -> sqlite3.Connection:
        """The current user's TENANT data DB (incidents, alerts, audit...). Isolated per tenant."""
        if "conn" not in g:
            u = auth.current_user()
            g.conn = store.connect_tenant(db_path, u["tenant"] if u else store.DEFAULT_TENANT)
        return g.conn

    @app.teardown_appcontext
    def close_cdb(_exc: BaseException | None) -> None:
        conn = g.pop("cconn", None)
        if conn is not None:
            conn.close()

    @app.teardown_appcontext
    def close_db(_exc: BaseException | None) -> None:
        conn = g.pop("conn", None)
        if conn is not None:
            conn.close()

    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    @app.context_processor
    def inject() -> dict:
        u = auth.current_user()
        if not u:   # login page: keep it light, no DB/model calls
            return {"csrf_token": csrf_token(), "user": None}
        ok, label = ai_status()
        return {"csrf_token": csrf_token(), "user": u, "analyst": u["name"], "can_act": auth.has_role("analyst"),
                "is_admin": auth.has_role("admin"), "ai_ok": ok, "ai_label": label,
                "nav": request.endpoint, "autopilot": store.get_setting(db(), "autopilot", "off") == "on"}

    PUBLIC_ENDPOINTS = {"login", "login_post", "static"}

    @app.before_request
    def security_checks() -> None:
        host = (request.host or "").rsplit(":", 1)[0].strip("[]")
        if host not in allowed_hosts:
            abort(400, "unexpected Host header")      # DNS rebinding protection (SOC_ALLOWED_HOSTS to extend)
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            expected = session.get("csrf", "")
            if not sent or not expected or not hmac.compare_digest(sent, expected):
                abort(400, "CSRF token missing or invalid: reload the page and try again")
        if request.endpoint not in PUBLIC_ENDPOINTS and not auth.current_user():
            if request.path.startswith("/api/"):
                abort(401)
            return redirect(url_for("login"))

    @app.after_request
    def add_headers(resp):
        resp.headers.update(SECURITY_HEADERS)
        return resp

    # ---------- view models: one place builds what a page (and the assistant) sees ----------

    def queue_view(conn: sqlite3.Connection, show_all: bool, filters: dict | None = None) -> dict:
        f = filters or {}
        status = None if (show_all or f.get("status") == "all") else (f.get("status") or "open")
        rows = store.query_incidents(conn, status=status, priority=f.get("priority"),
                                     q=f.get("q"), assignee=f.get("assignee"))
        incidents = []
        for r in rows:
            props = store.get_proposals(conn, r["id"])
            incidents.append({"row": r, "pending": sum(p["status"] == "proposed" for p in props),
                              "approved": sum(p["status"] == "approved" for p in props), "total": len(props)})
        if f.get("view") == "needs_approval":
            incidents = [i for i in incidents if i["pending"]]
        last_run = conn.execute("SELECT * FROM audit_log WHERE event = 'pipeline_run' ORDER BY id DESC LIMIT 1").fetchone()
        open_all = store.query_incidents(conn, status="open")
        counts = {p: sum(1 for r in open_all if r["priority"] == p) for p in ("critical", "high", "medium", "low")}
        buckets = insights.activity(store.recent_alerts(conn, hours=24), hours=24)
        pending_total = conn.execute("SELECT COUNT(*) n FROM proposals WHERE status = 'proposed'").fetchone()["n"]
        return {"incidents": incidents, "show_all": show_all, "last_run": last_run, "counts": counts,
                "pending_total": pending_total,
                "filters": f, "buckets": buckets, "radar": charts.radar_24h(buckets, store.list_incidents(conn, None)),
                "chart_total": sum(b.total for b in buckets),
                "alerts_24h": {p: sum(b.counts.get(p, 0) for b in buckets) for p in reversed(insights.PRIORITY_ORDER)}}

    def overview_view(conn: sqlite3.Connection) -> dict:
        """SOC landing dashboard: the numbers a shift lead glances at first."""
        open_incs = store.list_incidents(conn, "open")
        counts = {p: sum(1 for r in open_incs if r["priority"] == p) for p in ("critical", "high", "medium", "low")}
        pending = conn.execute("SELECT COUNT(*) n FROM proposals WHERE status = 'proposed'").fetchone()["n"]
        approved = conn.execute("SELECT COUNT(*) n FROM proposals WHERE status = 'approved'").fetchone()["n"]
        buckets = insights.activity(store.recent_alerts(conn, hours=24), hours=24)
        since24 = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")  # matches store.now()
        autop = conn.execute("SELECT COUNT(*) n FROM audit_log WHERE event = 'proposal_executed' "
                             "AND actor = 'autopilot' AND at >= ?", (since24,)).fetchone()["n"]
        stats = insights.verdict_stats(store.list_incidents(conn, None))
        totals = insights.FamilyStats("all")
        for s in stats:
            for f in ("open", "closed", "true_positive", "benign", "false_positive"):
                setattr(totals, f, getattr(totals, f) + getattr(s, f))
            totals.close_minutes += s.close_minutes
        ents = insights.entities(store.recent_alerts(conn, hours=store.ALERT_RETENTION_DAYS * 24))
        last_run = conn.execute("SELECT * FROM audit_log WHERE event = 'pipeline_run' ORDER BY id DESC LIMIT 1").fetchone()
        return {"counts": counts, "open_total": len(open_incs), "pending": pending, "approved": approved,
                "autopilot_24h": autop, "buckets": buckets, "radar": charts.radar_24h(buckets, store.list_incidents(conn, None)),
                "chart_total": sum(b.total for b in buckets), "alerts_24h": sum(b.total for b in buckets),
                "alerts_24h_by_prio": {p: sum(b.counts.get(p, 0) for b in buckets) for p in reversed(insights.PRIORITY_ORDER)},
                "mttr": totals.median_close_minutes, "fp_rate": totals.fp_rate, "family_stats": stats,
                "top_ips": ents.get("ip", [])[:5], "top_users": ents.get("user", [])[:5],
                "top_hosts": ents.get("host", [])[:5], "recent": open_incs[:8], "last_run": last_run,
                "sensors": store.sensor_stats(conn, hours=24)}

    def incident_view(conn: sqlite3.Connection, r: sqlite3.Row) -> dict:
        proposals = []
        for p in store.get_proposals(conn, r["id"]):
            try:
                preview, error = plan(p["action"], p["target"]), None
            except InvalidTarget as exc:
                preview, error = None, str(exc)
            proposals.append({"row": p, "plan": preview, "error": error})
        alert_rows = store.get_alerts(conn, json.loads(r["alert_ids"]))
        audit_rows = list(reversed(store.audit_entries(conn, r["id"], limit=200)))
        hosts, ips = insights.hosts_and_ips(r, alert_rows)
        # Loading the GeoIP database takes seconds: only do it when there is a public IP to look up.
        geo_db = geoip.default_db() if any(ip_scope(ip) == "public" for ip in ips) else None
        involved = {k: v for k, v in insights.entities(alert_rows).items() if k not in ("host", "ip")}
        targets = set(hosts) | set(ips) | {p["row"]["target"] for p in proposals}
        for ents in involved.values():
            targets |= {e.value for e in ents}
        return {"inc": r, "proposals": proposals, "audit": audit_rows, "hosts": hosts,
                "summary": insights.plain_summary(r, alert_rows) if alert_rows else None,
                "locations": [geoip.locate(ip, hosts[0] if hosts else None, geo_db) for ip in ips],
                "involved": involved, "allowed_targets": {t for t in targets if t},
                "timeline": insights.timeline(alert_rows, audit_rows)}

    # ---------- pages ----------

    @app.get("/")
    def overview():
        return render_template("overview.html", **overview_view(db()))

    @app.get("/api/overview.json")
    def overview_json():
        """Polled by overview.js to refresh the KPI tiles + severity counts live (no full reload)."""
        v = overview_view(db())
        return jsonify({"generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "kpis": {"pending": v["pending"], "open": v["open_total"],
                                 "alerts_24h": v["alerts_24h"], "autopilot_24h": v["autopilot_24h"]},
                        "counts": v["counts"]})

    @app.get("/queue")
    def index():
        conn = db()
        me = auth.current_user()["name"]
        filters = {"priority": request.args.get("priority") or None,
                   "status": request.args.get("status") or None,
                   "q": request.args.get("q") or None,
                   "view": request.args.get("view") or None,
                   "assignee": me if request.args.get("assignee") == "me" else None}
        show_all = request.args.get("all") == "1"
        return render_template("index.html", **queue_view(conn, show_all, filters),
                               chat_scope="overview", chat=store.chat_history(conn, "overview"),
                               suggestions=assistant.SUGGESTED_OVERVIEW, verdicts=approval.VERDICTS)

    @app.get("/incident/<inc_id>")
    def incident(inc_id: str):
        conn = db()
        r = store.get_incident(conn, inc_id)
        if r is None:
            abort(404)
        view = incident_view(conn, r)
        view.pop("allowed_targets", None)   # internal, not for the template
        return render_template("incident.html", **view, verdicts=approval.VERDICTS,
                               geo_attribution=geoip.ATTRIBUTION, chat_scope=inc_id,
                               chat=store.chat_history(conn, inc_id), suggestions=assistant.SUGGESTED_INCIDENT,
                               assessment=store.latest_assessment(conn, inc_id))

    def feed_row(r: sqlite3.Row) -> dict:
        """Compact, safe view of a stored alert for the live feed (JSON + template)."""
        data = {}
        try:
            data = json.loads(r["data"])
        except (ValueError, TypeError):
            pass
        return {"id": r["id"], "ts": r["timestamp"][:19].replace("T", " "), "priority": r["priority"],
                "sensor": r["sensor"], "type": r["source"], "rule_id": r["rule_id"], "description": r["description"],
                "agent": r["agent_name"], "user": r["user"] or "", "src_ip": r["src_ip"] or "",
                "scope": data.get("src_ip_scope") or ""}

    FEED_LIMIT = 100

    @app.get("/alerts")
    def alerts_feed():
        conn = db()
        prio = request.args.get("priority") or None
        sensor = request.args.get("sensor") or None
        q = request.args.get("q") or None
        rows = store.latest_alerts(conn, FEED_LIMIT, priority=prio, sensor=sensor, q=q)
        return render_template("alerts.html", alerts=[feed_row(r) for r in rows], sensors=store.sensors(conn),
                               sel_priority=prio or "", sel_sensor=sensor or "", q=q or "",
                               total=conn.execute("SELECT COUNT(*) n FROM alerts").fetchone()["n"])

    @app.get("/api/alerts.json")
    def alerts_json():
        """Polled by live.js for the auto-updating feed. Same filters as the page (query string)."""
        conn = db()
        rows = store.latest_alerts(conn, FEED_LIMIT, priority=request.args.get("priority") or None,
                                   sensor=request.args.get("sensor") or None, q=request.args.get("q") or None)
        return jsonify({"alerts": [feed_row(r) for r in rows],
                        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds")})

    @app.get("/entity")
    def entity():
        """Pivot page. Query string (not path) because values contain ':' '\\' and spaces."""
        etype = request.args.get("type", "")
        value = request.args.get("value", "")[:300]
        if etype not in insights.ENTITY_TYPES or not value:
            abort(404)
        conn = db()
        p = insights.pivot(etype, value, store.recent_alerts(conn, hours=store.ALERT_RETENTION_DAYS * 24),
                           store.list_incidents(conn, None))
        location = None
        if etype == "ip":
            hosts = [e.value for e in p.related.get("host", [])]
            if not hosts and p.incidents:
                hosts = insights.hosts_and_ips(p.incidents[0], [])[0]
            geo_db = geoip.default_db() if ip_scope(value) == "public" else None
            location = geoip.locate(value, hosts[0] if hosts else None, geo_db)
        counts = {prio: n for prio in reversed(insights.PRIORITY_ORDER)
                  if (n := sum(r["priority"] == prio for r in p.alerts))}
        return render_template("entity.html", p=p, label=insights.ENTITY_TYPES[etype][0], location=location,
                               counts=counts, timeline=insights.timeline(p.alerts, []),
                               retention_days=store.ALERT_RETENTION_DAYS, geo_attribution=geoip.ATTRIBUTION)

    @app.get("/metrics")
    def metrics():
        stats = insights.verdict_stats(store.list_incidents(db(), None))
        totals = insights.FamilyStats("all")
        for s in stats:
            for f in ("open", "closed", "true_positive", "benign", "false_positive", "no_verdict"):
                setattr(totals, f, getattr(totals, f) + getattr(s, f))
            totals.close_minutes += s.close_minutes
        return render_template("metrics.html", stats=stats, totals=totals)

    @app.get("/audit")
    def audit_view():
        return render_template("audit.html", entries=store.audit_entries(db(), limit=300))

    # ---------- auth ----------

    @app.get("/login")
    def login():
        if auth.current_user():
            return redirect(url_for("overview"))
        return render_template("login.html")

    @app.post("/login")
    def login_post():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = auth.authenticate(cdb(), username, password)
        if not user:
            flash("Invalid username or password.", "error")
            return redirect(url_for("login"))
        auth.login_user(user)
        store.touch_login(cdb(), user["username"])
        session.permanent = False
        nxt = session.pop("next", None)
        return redirect(nxt or url_for("overview"))

    @app.post("/logout")
    def logout():
        auth.logout_user()
        flash("Signed out.", "ok")
        return redirect(url_for("login"))

    @app.get("/users")
    @auth.require_role("admin")
    def users():
        return render_template("users.html", users=store.list_users(cdb()), roles=auth.ROLES, tenants=sorted({u["tenant"] for u in store.list_users(cdb())}))

    @app.post("/users/add")
    @auth.require_role("admin")
    def users_add():
        name, role = request.form.get("username", "").strip(), request.form.get("role", "viewer")
        pw = request.form.get("password", "")
        tenant = (request.form.get("tenant", "").strip() or store.DEFAULT_TENANT)
        if not auth.valid_username(name) or role not in auth.ROLES or len(pw) < 8 or not store.valid_tenant(tenant):
            flash("Need a valid username, tenant, role, and a password of at least 8 characters.", "error")
        elif store.get_user(cdb(), name):
            flash(f"User {name!r} already exists.", "error")
        else:
            store.create_user(cdb(), name, auth.hash_password(pw), role, tenant)
            with cdb() as c:
                store.audit(c, actor(), "user_created", note=f"{name} ({role}) tenant={tenant}")
            flash(f"Created user {name} ({role}) in tenant {tenant}.", "ok")
        return redirect(url_for("users"))

    @app.post("/users/role")
    @auth.require_role("admin")
    def users_role():
        name, role = request.form.get("username", "").strip(), request.form.get("role", "")
        if role in auth.ROLES and store.get_user(cdb(), name):
            store.set_user_role(cdb(), name, role)
            with cdb() as c:
                store.audit(c, actor(), "user_role_changed", note=f"{name} -> {role}")
            flash(f"{name} is now {role}.", "ok")
        return redirect(url_for("users"))

    # ---------- actions (POST only, CSRF-checked above) ----------

    def actor() -> str:
        """The audit actor is the logged-in user — not a value the browser can set."""
        u = auth.current_user()
        return u["name"] if u else ""

    def deny_viewer():
        """Block state-changing actions for viewers (read-only role)."""
        if not auth.has_role("analyst"):
            abort(403)

    def do(fn, success: str):
        try:
            out = fn()
        except approval.ApprovalError as exc:
            flash(f"Refused: {exc}", "error")
            return
        flash(out if isinstance(out, str) and out else success, "ok")

    @app.post("/proposal/<int:pid>/<verb>")
    def proposal_action(pid: int, verb: str):
        deny_viewer()
        conn = db()
        p = store.get_proposal(conn, pid)
        if p is None:
            abort(404)
        by = actor()
        if verb == "approve":
            do(lambda: approval.approve(conn, pid, by, request.form.get("note", "")), f"Proposal #{pid} approved")
        elif verb == "reject":
            do(lambda: approval.reject(conn, pid, by, request.form.get("reason", "")), f"Proposal #{pid} rejected")
        elif verb == "execute":
            do(lambda: approval.run_approved(conn, pid, by), f"Proposal #{pid} executed")
        else:
            abort(404)
        return redirect(url_for("incident", inc_id=p["incident_id"]))

    @app.post("/incident/<inc_id>/close")
    def close(inc_id: str):
        deny_viewer()
        by = actor()
        do(lambda: approval.close_incident(db(), inc_id, by, request.form.get("note", ""),
                                           request.form.get("verdict", "")), f"{inc_id} closed")
        return redirect(url_for("incident", inc_id=inc_id))

    @app.post("/incident/<inc_id>/assign")
    def assign(inc_id: str):
        deny_viewer()
        conn = db()
        if store.get_incident(conn, inc_id) is None:
            abort(404)
        who = actor() if request.form.get("to") == "me" else None
        store.assign_incident(conn, inc_id, who)
        with conn:
            store.audit(conn, actor(), "incident_assigned", inc_id, assignee=who or "(unassigned)")
        flash(f"{inc_id} {'assigned to ' + who if who else 'unassigned'}.", "ok")
        return redirect(request.form.get("back") or url_for("incident", inc_id=inc_id))

    @app.post("/incidents/bulk-close")
    def bulk_close():
        deny_viewer()
        ids = [i for i in request.form.getlist("ids") if i][:200]
        if not ids:
            flash("Select at least one incident.", "error")
            return redirect(url_for("index"))
        def run():
            res = approval.bulk_close(db(), ids, actor(), request.form.get("verdict", ""),
                                      request.form.get("note", ""))
            msg = f"Closed {res['closed']} incident(s)."
            if res["errors"]:
                msg += f" {len(res['errors'])} could not close (approved actions pending)."
            return msg
        do(run, "")
        return redirect(request.form.get("back") or url_for("index"))

    @app.post("/incident/<inc_id>/respond")
    def respond(inc_id: str):
        """Run the responder agent: store its assessment and add its (vetted) suggested proposals.
        It never approves or executes; its proposals still need you."""
        deny_viewer()
        conn = db()
        r = store.get_incident(conn, inc_id)
        if r is None:
            abort(404)
        v = incident_view(conn, r)
        family = r["key"].split("|", 1)[0]
        context = assistant.incident_context(r, summary=v["summary"], hosts=v["hosts"], locations=v["locations"],
                                             involved=v["involved"], proposals=v["proposals"], timeline=v["timeline"])

        if request.headers.get("X-Stream") == "1":
            messages, skills = responder.stream_messages(family, context)
            allowed = v["allowed_targets"]
            _tenant = auth.current_user()["tenant"]

            def generate():
                parts, start = [], time.monotonic()
                try:
                    llm = responder_factory()
                    for chunk in llm.stream(messages, fmt=responder.RESPONSE_SCHEMA):
                        parts.append(chunk)
                        yield chunk
                except Exception as exc:  # Ollama down / model missing
                    yield f"\n[responder unavailable: {exc}]"
                    return
                assessment, errors = responder.parse("".join(parts))
                c = store.connect_tenant(db_path, _tenant)   # the request connection may be closed mid-stream
                try:
                    if not assessment:
                        yield "\n\u0004ERR " + "; ".join(errors[:2])
                        return
                    c2 = assessment
                    store.save_assessment(c, inc_id, llm.name, c2.assessment, c2.confidence,
                                          c2.attacker_next_steps, [s["name"] for s in skills], time.monotonic() - start)
                    proposals, rejected = responder.actions_to_proposals(c2, allowed)
                    added = store.add_agent_proposals(c, inc_id, proposals)
                    yield f"\n\u0004OK added {added} action(s)" + (f", {len(rejected)} blocked" if rejected else "")
                finally:
                    c.close()
            return Response(stream_with_context(generate()), mimetype="text/plain; charset=utf-8",
                            headers={"X-Accel-Buffering": "no"})
        try:
            result = responder.respond(responder_factory(), family, context)
        except Exception as exc:  # Ollama down / model missing
            flash(f"Responder unavailable: {exc}", "error")
            return redirect(url_for("incident", inc_id=inc_id) + "#agent")
        if not result.assessment:
            flash("Responder returned no valid answer: " + "; ".join(result.errors[:2]), "error")
            return redirect(url_for("incident", inc_id=inc_id) + "#agent")
        a = result.assessment
        store.save_assessment(conn, inc_id, result.model, a.assessment, a.confidence,
                              a.attacker_next_steps, result.skills_used, result.duration_s)
        proposals, rejected = responder.actions_to_proposals(a, v["allowed_targets"])
        added = store.add_agent_proposals(conn, inc_id, proposals)
        msg = f"Responder assessed this incident ({a.confidence} confidence); {added} action(s) suggested for your approval."
        if rejected:
            msg += f" {len(rejected)} suggestion(s) blocked by safety checks."
        flash(msg, "ok")
        return redirect(url_for("incident", inc_id=inc_id) + "#agent")

    @app.post("/autopilot")
    def autopilot_toggle():
        deny_viewer()
        want = "on" if request.form.get("enabled") == "on" else "off"
        conn = db()
        store.set_setting(conn, "autopilot", want)
        with conn:
            store.audit(conn, actor(), "autopilot_" + ("enabled" if want == "on" else "disabled"))
        flash(f"Autopilot {'ENABLED' if want == 'on' else 'disabled'}. "
              + ("Rule-critical incidents will be auto-contained (dry-run) on the next run." if want == "on"
                 else "Nothing acts without your approval."), "ok" if want == "off" else "error")
        return redirect(request.form.get("back") or url_for("index"))

    # ---------- assistant (advice only: no route here changes incidents or proposals) ----------

    @app.post("/assistant/<scope>/ask")
    def assistant_ask(scope: str):
        conn = db()
        if scope == "overview":
            q = queue_view(conn, show_all=False)
            context = assistant.overview_context(q["incidents"], q["alerts_24h"], q["last_run"]["at"] if q["last_run"] else None)
            back = url_for("index")
        else:
            r = store.get_incident(conn, scope)
            if r is None:
                abort(404)
            v = incident_view(conn, r)
            context = assistant.incident_context(r, summary=v["summary"], hosts=v["hosts"], locations=v["locations"],
                                                 involved=v["involved"], proposals=v["proposals"], timeline=v["timeline"])
            back = url_for("incident", inc_id=scope)
        # the question can come from the textarea or a suggestion button (both named "question")
        question = next((q.strip() for q in request.form.getlist("question") if q.strip()), "")[:assistant.MAX_QUESTION_CHARS]
        streaming = request.headers.get("X-Stream") == "1"
        if not question:
            if streaming:
                return Response("Type a question first.", status=400, mimetype="text/plain")
            flash("Type a question first.", "error")
            return redirect(back + "#assistant")
        messages = assistant.build_messages(context, store.chat_history(conn, scope, limit=assistant.HISTORY_TURNS), question)
        store.save_chat(conn, scope, "user", actor() or "analyst", question)
        _tenant = auth.current_user()["tenant"]

        def generate():
            parts: list[str] = []
            start = time.monotonic()
            try:
                llm = llm_factory()
                for chunk in llm.stream(messages):
                    parts.append(chunk)
                    yield chunk
            except Exception as exc:  # Ollama down / model missing: tell the analyst, store nothing
                yield f"\n[assistant unavailable: {exc}]"
                return
            c = store.connect_tenant(db_path, _tenant)   # the request's connection may be closed while streaming
            try:
                store.save_chat(c, scope, "assistant", llm.name, "".join(parts).strip(), time.monotonic() - start)
            finally:
                c.close()

        if streaming:
            return Response(stream_with_context(generate()), mimetype="text/plain; charset=utf-8",
                            headers={"X-Accel-Buffering": "no"})
        answer = "".join(generate())             # no JavaScript: wait for the whole answer, then reload
        if "[assistant unavailable:" in answer:
            flash(answer.strip(), "error")
        return redirect(back + "#assistant")

    @app.post("/run")
    def run():
        deny_viewer()
        runner = pipeline_runner or _default_runner
        try:
            stats = runner(db())
        except Exception as exc:  # Wazuh down, bad credentials, ...: show it, don't crash the page
            flash(f"Pipeline run failed: {exc}", "error")
            return redirect(url_for("index"))
        s = stats.saved
        flash(f"Pipeline: {stats.alerts} alerts -> {stats.incidents} incidents "
              f"({s.get('new', 0)} new, {s.get('updated', 0)} updated, {s.get('new_proposals', 0)} new proposals)", "ok")
        return redirect(url_for("index"))

    return app


def _responder_llm():
    """Agent brain: JSON output, a bit of headroom. OLLAMA_AGENT_MODEL overrides the default model."""
    from soc.ai.llm import llm_from_env
    from soc.checks import load_env
    env = load_env()
    if env.get("OLLAMA_AGENT_MODEL"):
        env = {**env, "OLLAMA_MODEL": env["OLLAMA_AGENT_MODEL"]}
    llm = llm_from_env(env)
    llm.temperature, llm.max_tokens, llm.timeout_s = 0.1, 600, 300.0
    return llm


def _assistant_llm():
    """Chat model: a little warmer than triage (temperature 0.2) and a longer answer cap."""
    from soc.ai.llm import llm_from_env
    from soc.checks import load_env
    llm = llm_from_env(load_env())
    llm.temperature, llm.max_tokens, llm.timeout_s = 0.2, 350, 300.0
    return llm


def _cached_ai_status(ttl_s: float = 30.0):
    """Header pill: is Ollama up with the model? Checked at most every 30 s so pages stay fast."""
    cache: dict = {"at": -ttl_s, "value": (False, "AI: checking")}

    def status() -> tuple[bool, str]:
        if time.monotonic() - cache["at"] >= ttl_s:
            from soc.checks import check_ollama, load_env, resolve_ollama_url
            env = load_env()
            model = env.get("OLLAMA_MODEL", "qwen2.5:3b")
            result = check_ollama(resolve_ollama_url(env), model)
            cache["value"] = (result.ok, f"{model} online" if result.ok else "AI offline")
            cache["at"] = time.monotonic()
        return cache["value"]
    return status


def _default_runner(conn: sqlite3.Connection):
    """Rules-only refresh from the web (the AI takes minutes on CPU; use the CLI `run --ai` for that)."""
    from soc.agent.pipeline import fetch_alerts, run_pipeline
    from soc.checks import load_env
    return run_pipeline(conn, fetch_alerts(load_env(), "24h"))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SOC console")
    p.add_argument("--port", type=int, default=int(os.environ.get("SOC_PORT", DEFAULT_PORT)))
    p.add_argument("--host", default=os.environ.get("SOC_BIND", "127.0.0.1"),
                   help="bind address; keep 127.0.0.1 and expose via a tunnel (default)")
    p.add_argument("--prod", action="store_true", default=os.environ.get("SOC_PROD") == "1",
                   help="serve with waitress (production WSGI) instead of the Flask dev server")
    args = p.parse_args(argv)
    with store.connect() as conn:          # first run: create an admin so the owner can log in
        msg = auth.ensure_seed_admin(conn)
    if msg:
        print(msg)
    app = create_app()
    if args.prod:
        try:
            from waitress import serve
        except ImportError:
            print("waitress not installed: pip install -r requirements.txt (or drop --prod)"); return 1
        print(f"SOC console (production/waitress) on http://{args.host}:{args.port}  (Ctrl+C to stop)")
        serve(app, host=args.host, port=args.port, threads=8, ident="soc")
    else:
        print(f"SOC console (dev) on http://{args.host}:{args.port}  (Ctrl+C to stop)")
        app.run(host=args.host, port=args.port, debug=False)   # never debug=True: it allows code execution
    return 0


if __name__ == "__main__":
    sys.exit(main())
