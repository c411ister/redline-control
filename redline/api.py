"""HTTP API of the Control Plane. Bound to localhost only (REQ-13); operators authenticate with bearer tokens."""
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from . import audit, events
from .db import connect
from .reconcile import OpenShellRuntime, reconcile
from .store import Conflict, Invalid, NotFound, Store
from .toolgw import ToolGateway
from .policy_engine import PolicyEngine
from .killswitch import KillSwitch, sudo_helper

# Which roles may call which group of endpoints.
READ = {"admin", "operator", "auditor"}
MANAGE_CUSTOMERS = {"admin"}
MANAGE_OPERATIONS = {"admin", "operator"}


class CustomerIn(BaseModel):
    id: str = Field(max_length=32)
    name: str = Field(max_length=200)


class StatusIn(BaseModel):
    status: str


class OperationIn(BaseModel):
    name: str = Field(max_length=32)
    starts_at: str
    ends_at: str


class AgentIn(BaseModel):
    name: str = Field(max_length=32)
    role: str


class ToolPolicyIn(BaseModel):
    targets: list
    tools: dict


class ScopeIn(BaseModel):
    targets: list
    binaries: list
    tools: dict = Field(default_factory=dict)
    forbidden_args: list = Field(default_factory=list)
    valid_from: str
    valid_until: str


class ApproveIn(BaseModel):
    preview_hash: str
    acknowledge_broad: bool = False


class RejectIn(BaseModel):
    reason: str = Field(default="", max_length=500)


class KillIn(BaseModel):
    mode: str = "full"
    reason: str = Field(default="operator kill switch", max_length=200)


class AssignIn(BaseModel):
    customers: list


class RetentionIn(BaseModel):
    days: int


class OperatorIn(BaseModel):
    username: str = Field(max_length=32)
    role: str


def create_app(db_path, runtime=None, engine_runner=None, kill_helper=None, kill_runner=None):
    store = Store(connect(db_path))
    runtime = runtime or OpenShellRuntime()
    app = FastAPI(title="Redline Control", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store
    toolgw = ToolGateway(store)
    killswitch = KillSwitch(store, helper=kill_helper or sudo_helper, runner=kill_runner)
    engine = PolicyEngine(store, runner=engine_runner, killswitch=killswitch)

    def scope_of(who):
        """None = all customers (admins, unassigned operators); otherwise the assigned customer ids."""
        name = who.split(":", 1)[1]
        if role_of(who) == "admin":
            return None
        rows = [r["customer_id"] for r in store.conn.execute(
            "SELECT customer_id FROM operator_customers WHERE username=?", (name,))]
        return rows or None

    def require_customer(who, cid):
        allowed = scope_of(who)
        if allowed is not None and cid not in allowed:
            store.record(events.build("auth.access", actor=who, target=f"customer:{cid}", action="read",
                                      decision="Deny", reason="customer not assigned to operator"))
            raise HTTPException(403, "customer not assigned to this operator")

    def audit_read(who, what, customer_id=events.PLATFORM, operation_id=events.PLATFORM):
        """Reading audit data is itself recorded (KVKK access logging), in the stream that was read."""
        if operation_id != events.PLATFORM:
            customer_id = store.get_operation(operation_id)["customer_id"]
        store.record(events.build("auth.access", actor=who, target=what, action="audit-read", decision="Allow",
                                  reason="audit data read", customer_id=customer_id, operation_id=operation_id))

    def role_of(who):
        name = who.split(":", 1)[1]
        return next(o["role"] for o in store.list_operators() if o["username"] == name)

    # Security headers on every response (dashboard and API). No inline scripts or styles are used,
    # so the CSP can forbid them; the dashboard may only talk to this origin and cannot be framed.
    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(NotFound)
    async def _nf(_, e):
        return JSONResponse({"error": "not_found", "detail": str(e)}, 404)

    @app.exception_handler(Conflict)
    async def _cf(_, e):
        return JSONResponse({"error": "conflict", "detail": str(e)}, 409)

    @app.exception_handler(Invalid)
    async def _iv(_, e):
        return JSONResponse({"error": "invalid", "detail": str(e)}, 422)

    def require(roles):
        def dep(request: Request):
            auth = request.headers.get("authorization", "")
            token = auth[7:] if auth.lower().startswith("bearer ") else ""
            op = store.operator_for_token(token) if token else None
            path = f"{request.method} {request.url.path}"
            if op is None:
                store.record(events.build("auth.access", actor="anonymous", target=path, action="authenticate",
                                          decision="Deny", reason="missing or invalid token"))
                raise HTTPException(401, "authentication required")
            if op["role"] not in roles:
                store.record(events.build("auth.access", actor=f"operator:{op['username']}", target=path,
                                          action="authorize", decision="Deny", reason=f"role {op['role']} not allowed"))
                raise HTTPException(403, "role not allowed")
            return f"operator:{op['username']}"
        return dep

    # -- dashboard (stage 11) ------------------------------------------------------
    dashboard = Path(__file__).resolve().parent / "dashboard"
    media = {"index.html": "text/html", "app.js": "text/javascript", "style.css": "text/css"}

    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/dashboard/")

    @app.get("/dashboard/", include_in_schema=False)
    def dashboard_index():
        return FileResponse(dashboard / "index.html", media_type="text/html")

    @app.get("/dashboard/{name}", include_in_schema=False)
    def dashboard_file(name: str):
        if name not in media:                      # fixed allowlist: no path traversal
            raise HTTPException(404, "not found")
        return FileResponse(dashboard / name, media_type=media[name])

    @app.get("/me")
    def me(who=Depends(require(READ))):
        name = who.split(":", 1)[1]
        customers = [r["customer_id"] for r in store.conn.execute(
            "SELECT customer_id FROM operator_customers WHERE username=? ORDER BY customer_id", (name,))]
        return {"username": name, "role": role_of(who), "customers": customers if role_of(who) != "admin" else []}

    # -- operators ---------------------------------------------------------------
    @app.post("/operators", status_code=201)
    def create_operator(body: OperatorIn, who=Depends(require(MANAGE_CUSTOMERS))):
        token = store.create_operator(body.username, body.role, who)
        return {"username": body.username, "role": body.role, "token": token}

    @app.get("/operators")
    def list_operators(who=Depends(require(MANAGE_CUSTOMERS))):
        return store.list_operators()

    @app.post("/operators/{username}/disable")
    def disable_operator(username: str, who=Depends(require(MANAGE_CUSTOMERS))):
        store.disable_operator(username, who)
        return {"username": username, "disabled": True}

    # -- customers ---------------------------------------------------------------
    @app.post("/customers", status_code=201)
    def create_customer(body: CustomerIn, who=Depends(require(MANAGE_CUSTOMERS))):
        return store.create_customer(body.id, body.name, who)

    @app.get("/customers")
    def list_customers(who=Depends(require(READ))):
        allowed = scope_of(who)
        return [c for c in store.list_customers() if allowed is None or c["id"] in allowed]

    @app.get("/customers/{cid}")
    def get_customer(cid: str, who=Depends(require(READ))):
        require_customer(who, cid)
        return store.get_customer(cid)

    @app.post("/customers/{cid}/status")
    def set_customer_status(cid: str, body: StatusIn, who=Depends(require(MANAGE_CUSTOMERS))):
        return store.set_customer_status(cid, body.status, who)

    # -- operations --------------------------------------------------------------
    @app.post("/customers/{cid}/operations", status_code=201)
    def create_operation(cid: str, body: OperationIn, who=Depends(require(MANAGE_OPERATIONS))):
        return store.create_operation(cid, body.name, body.starts_at, body.ends_at, who)

    @app.get("/operations")
    def list_operations(customer_id: Optional[str] = None, who=Depends(require(READ))):
        allowed = scope_of(who)
        return [o for o in store.list_operations(customer_id) if allowed is None or o["customer_id"] in allowed]

    @app.get("/operations/{oid}")
    def get_operation(oid: str, who=Depends(require(READ))):
        return store.get_operation(oid)

    @app.post("/operations/{oid}/activate")
    def activate_operation(oid: str, who=Depends(require(MANAGE_OPERATIONS))):
        return store.activate_operation(oid, who)

    @app.post("/operations/{oid}/close")
    def close_operation(oid: str, who=Depends(require(MANAGE_OPERATIONS))):
        """Closing stops every sandbox of the operation through the Kill Switch first."""
        store.get_operation(oid)
        report = killswitch.kill_operation(oid, who, reason="operation closed")
        return {**store.close_operation(oid, who), "kill_switch": report}

    @app.post("/operations/{oid}/kill")
    def kill_operation(oid: str, body: KillIn, who=Depends(require(MANAGE_OPERATIONS))):
        store.get_operation(oid)
        try:
            return killswitch.kill_operation(oid, who, body.mode, body.reason)
        except ValueError as e:
            raise HTTPException(422, str(e))

    @app.post("/agents/{aid}/kill")
    def kill_agent(aid: str, body: KillIn, who=Depends(require(MANAGE_OPERATIONS))):
        store.get_agent(aid)
        try:
            return killswitch.kill_agents([aid], who, body.mode, body.reason)
        except ValueError as e:
            raise HTTPException(422, str(e))

    @app.post("/agents/{aid}/restore-network")
    def restore_network(aid: str, who=Depends(require(MANAGE_OPERATIONS))):
        try:
            return killswitch.restore_network(aid, who)
        except ValueError as e:
            raise HTTPException(409, str(e))

    # -- agents ------------------------------------------------------------------
    @app.post("/operations/{oid}/agents", status_code=201)
    def register_agent(oid: str, body: AgentIn, who=Depends(require(MANAGE_OPERATIONS))):
        return store.register_agent(oid, body.name, body.role, who)

    @app.get("/operations/{oid}/agents")
    def list_agents(oid: str, who=Depends(require(READ))):
        store.get_operation(oid)
        return store.list_agents(oid)

    @app.post("/agents/{aid}/retire")
    def retire_agent(aid: str, who=Depends(require(MANAGE_OPERATIONS))):
        return store.retire_agent(aid, who)

    # -- tool gateway (operator side) --------------------------------------------
    @app.put("/operations/{oid}/tool-policy")
    def set_tool_policy(oid: str, body: ToolPolicyIn, who=Depends(require(MANAGE_OPERATIONS))):
        return toolgw.set_policy(oid, body.model_dump(), who)

    @app.get("/operations/{oid}/tool-policy")
    def get_tool_policy(oid: str, who=Depends(require(READ))):
        return toolgw.get_policy(oid)

    @app.post("/agents/{aid}/tool-token", status_code=201)
    def issue_tool_token(aid: str, who=Depends(require(MANAGE_OPERATIONS))):
        """The token is shown once; store it as the agent's OpenShell provider credential, never in the image."""
        return {"agent_id": aid, "token": toolgw.issue_token(aid, who)}

    # -- scope workflow (stage 8) ------------------------------------------------
    @app.post("/operations/{oid}/scopes", status_code=201)
    def submit_scope(oid: str, body: ScopeIn, who=Depends(require(MANAGE_OPERATIONS))):
        return engine.submit(oid, body.model_dump(), who)

    @app.get("/operations/{oid}/scopes")
    def list_scopes(oid: str, who=Depends(require(READ))):
        return engine.list(oid)

    @app.get("/operations/{oid}/scopes/{version}")
    def get_scope(oid: str, version: int, who=Depends(require(READ))):
        return engine.get(oid, version)

    @app.post("/operations/{oid}/scopes/{version}/approve")
    def approve_scope(oid: str, version: int, body: ApproveIn, who=Depends(require(MANAGE_OPERATIONS))):
        return engine.approve(oid, version, who, role_of(who), body.preview_hash, body.acknowledge_broad)

    @app.post("/operations/{oid}/scopes/{version}/reject")
    def reject_scope(oid: str, version: int, body: RejectIn, who=Depends(require(MANAGE_OPERATIONS))):
        return engine.reject(oid, version, who, body.reason)

    @app.post("/operations/{oid}/scopes/{version}/activate")
    def activate_scope(oid: str, version: int, who=Depends(require(MANAGE_OPERATIONS))):
        return engine.activate(oid, version, who)

    # -- reconcile and events ----------------------------------------------------
    @app.post("/reconcile")
    def run_reconcile(who=Depends(require(MANAGE_OPERATIONS))):
        try:
            return reconcile(store, runtime, actor=who)
        except (RuntimeError, ValueError) as e:
            raise HTTPException(503, f"runtime unavailable: {e}")

    @app.get("/events")
    def list_events(customer_id: Optional[str] = None, operation_id: Optional[str] = None, limit: int = 500,
                    who=Depends(require(READ))):
        if customer_id:
            require_customer(who, customer_id)
        if operation_id:
            require_customer(who, store.get_operation(operation_id)["customer_id"])
        audit_read(who, "events", customer_id or events.PLATFORM, operation_id or events.PLATFORM)
        return store.list_events(customer_id, operation_id, limit, customers=scope_of(who))

    # -- audit (stage 10) ---------------------------------------------------------
    @app.get("/audit/verify")
    def audit_verify(who=Depends(require({"admin", "auditor"}))):
        if scope_of(who) is not None:
            raise HTTPException(403, "full verification needs an unscoped auditor or an admin")
        audit_read(who, "audit:verify")
        return audit.verify(store, audit.load_key(db_path))

    @app.post("/audit/checkpoint", status_code=201)
    def audit_checkpoint(who=Depends(require({"admin"}))):
        return audit.checkpoint(store, audit.load_key(db_path))

    @app.get("/audit/export")
    def audit_export(customer_id: str, operation_id: Optional[str] = None, who=Depends(require(READ))):
        require_customer(who, customer_id)
        store.get_customer(customer_id)
        audit_read(who, f"audit:export:{customer_id}", customer_id, operation_id or events.PLATFORM)
        return audit.export(store, customer_id, operation_id)

    @app.post("/operations/{oid}/audit/ingest")
    def audit_ingest(oid: str, who=Depends(require(MANAGE_OPERATIONS))):
        op = store.get_operation(oid)
        require_customer(who, op["customer_id"])
        added = {}
        for a in store.list_agents(oid):
            try:
                added[a["sandbox_name"]] = audit.ingest_from_openshell(store, a)
            except RuntimeError as e:
                added[a["sandbox_name"]] = f"failed: {e}"
        return added

    @app.get("/operations/{oid}/audit/correlation")
    def audit_correlation(oid: str, who=Depends(require(READ))):
        op = store.get_operation(oid)
        require_customer(who, op["customer_id"])
        audit_read(who, f"audit:correlation:{oid}", op["customer_id"], oid)
        return audit.correlate(store, oid, platform=engine.platform)

    @app.put("/customers/{cid}/retention")
    def set_retention(cid: str, body: RetentionIn, who=Depends(require(MANAGE_CUSTOMERS))):
        try:
            audit.set_retention(store, cid, body.days, who)
        except ValueError as e:
            raise HTTPException(422, str(e))
        return {"customer_id": cid, "days": body.days}

    @app.post("/audit/retention")
    def run_retention(who=Depends(require(MANAGE_CUSTOMERS))):
        return audit.apply_retention(store, who)

    @app.put("/operators/{username}/customers")
    def assign_customers(username: str, body: AssignIn, who=Depends(require(MANAGE_CUSTOMERS))):
        for cid in body.customers:
            store.get_customer(cid)
        with store.tx() as c:
            if not c.execute("SELECT 1 FROM operators WHERE username=?", (username,)).fetchone():
                raise NotFound(f"operator {username}")
            c.execute("DELETE FROM operator_customers WHERE username=?", (username,))
            for cid in body.customers:
                c.execute("INSERT INTO operator_customers VALUES (?,?)", (username, cid))
            store._emit(c, events.build("operator.change", actor=who, target=f"operator:{username}",
                                        action="assign-customers", decision="Allow",
                                        reason=f"customers {sorted(body.customers) or 'all'}"))
        return {"username": username, "customers": sorted(body.customers)}

    return app
