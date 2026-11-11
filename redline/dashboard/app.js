"use strict";
// Redline Control dashboard. All values from the API are untrusted (targets, reasons and outputs can
// come from systems under test), so the DOM is built with textContent only and no HTML is ever parsed.

const state = { token: null, me: null, ops: [], customers: [], selected: null, scopes: [], timer: null };
const $ = (id) => document.getElementById(id);
const MANAGE = new Set(["admin", "operator"]);

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return node;
}

function badge(value) {
  return el("span", { class: `badge ${String(value).replace(/[^A-Za-z-]/g, "")}`, text: value });
}

function toast(message) {
  const t = $("toast");
  t.textContent = message;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 5000);
}

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: { "Authorization": `Bearer ${state.token}`, ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401) {
    const wasSignedIn = Boolean(state.me);
    if (wasSignedIn) signOut();
    throw new Error(wasSignedIn ? "session expired" : "invalid token");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || data.error || `HTTP ${res.status}`);
  return data;
}

// ------------------------------------------------------------------ session
async function signIn(token) {
  state.token = token;
  state.me = await api("GET", "/me");
  sessionStorage.setItem("redline-token", token);
  $("login").hidden = true;
  $("app").hidden = false;
  $("logout").hidden = false;
  const scope = state.me.customers.length ? ` · customers: ${state.me.customers.join(", ")}` : "";
  $("whoami").textContent = `${state.me.username} (${state.me.role})${scope}`;
  $("platform").hidden = !(state.me.role === "admin" || (state.me.role === "auditor" && !state.me.customers.length));
  $("checkpoint").hidden = state.me.role !== "admin";
  $("op-actions").hidden = !MANAGE.has(state.me.role);
  await loadOperations();
  await refresh();
  state.timer = setInterval(() => { if ($("auto").checked) refresh().catch(() => {}); }, 5000);
}

function signOut() {
  sessionStorage.removeItem("redline-token");
  clearInterval(state.timer);
  Object.assign(state, { token: null, me: null, selected: null });
  $("app").hidden = true;
  $("logout").hidden = true;
  $("login").hidden = false;
  $("whoami").textContent = "";
}

// ------------------------------------------------------------------ operations
async function loadOperations() {
  [state.customers, state.ops] = await Promise.all([api("GET", "/customers"), api("GET", "/operations")]);
  const list = $("operations");
  list.replaceChildren();
  for (const c of state.customers) {
    list.append(el("li", { class: "cust", text: `${c.name} (${c.id})` }));
    for (const op of state.ops.filter((o) => o.customer_id === c.id)) {
      const btn = el("button", { "data-op": op.id, onclick: () => selectOperation(op.id) },
        el("strong", { text: op.name }), " ", badge(op.status));
      list.append(el("li", {}, btn));
    }
  }
  if (!state.ops.length) list.append(el("li", { class: "muted", text: "No operations visible." }));
}

async function selectOperation(oid) {
  state.selected = state.ops.find((o) => o.id === oid);
  for (const b of document.querySelectorAll("#operations button")) {
    b.setAttribute("aria-current", String(b.dataset.op === oid));
  }
  $("empty").hidden = true;
  $("operation").hidden = false;
  $("scope-detail").hidden = true;
  await refresh();
}

async function refresh() {
  if (!state.token) return;
  const tasks = [loadEvents()];
  if (state.selected) tasks.push(loadOperationDetail());
  await Promise.all(tasks);
}

async function loadOperationDetail() {
  const op = state.selected;
  const [agents, scopes, findings] = await Promise.all([
    api("GET", `/operations/${op.id}/agents`),
    api("GET", `/operations/${op.id}/scopes`),
    api("GET", `/operations/${op.id}/audit/correlation`),
  ]);
  state.scopes = scopes;
  const active = scopes.find((s) => s.status === "active");
  $("op-title").textContent = `${op.name} · ${op.customer_id}`;
  $("op-meta").textContent = `${op.id} · ${op.status} · ${op.starts_at} → ${op.ends_at} · active scope: ` +
    (active ? `v${active.version}` : "none (deny-all)");
  $("kill-op").disabled = op.status !== "active";

  const rows = agents.map((a) => {
    const buttons = el("div", { class: "row" });
    const actions = el("td", {}, buttons);
    if (MANAGE.has(state.me.role) && a.status === "registered") {
      buttons.append(
        el("button", { class: "ghost", onclick: () => killAgent(a, "network") }, "Cut network"),
        el("button", { class: "danger", onclick: () => killAgent(a, "full") }, "Kill"));
    }
    return el("tr", {}, el("td", { text: a.name }), el("td", { text: a.role }),
      el("td", { text: a.sandbox_name }), el("td", {}, badge(a.status)), actions);
  });
  $("agents").replaceChildren(...(rows.length ? rows : [el("tr", {}, el("td", { colspan: "5", class: "muted",
    text: "No agents." }))]));

  $("scopes").replaceChildren(...scopes.map((s) => el("tr", {},
    el("td", { text: `v${s.version}` }), el("td", {}, badge(s.status)), el("td", { text: s.created_by }),
    el("td", { text: s.approved_by || "—" }), el("td", { text: s.scope.valid_until }),
    el("td", {}, el("button", { class: "ghost", onclick: () => showScope(s.version) }, "Rules")))));

  $("correlation").replaceChildren(...(findings.length ? findings.map((f) => el("li", {},
    `${f.timestamp} · ${f.agent_id} · ${f.binary || "?"} → ${f.target} `, badge(f.decision)))
    : [el("li", { class: "muted", text: "None found in ingested OpenShell decisions." })]));
}

function showScope(version) {
  const s = state.scopes.find((x) => x.version === version);
  $("scope-detail").hidden = false;
  $("scope-detail-title").textContent = `Scope v${s.version} (${s.status}) · compiled rules`;
  $("scope-warnings").textContent = s.warnings.map((w) => `${w.code}: ${w.value} ${w.detail}`).join(" · ");
  $("scope-rules").textContent = JSON.stringify(s.compiled, null, 2);
  $("scope-hash").textContent = s.preview_hash;
  const canApprove = MANAGE.has(state.me.role) && s.status === "draft" && s.created_by !== `operator:${state.me.username}`;
  $("scope-approve-row").hidden = !canApprove;
  $("scope-approve").onclick = () => approveScope(s);
}

async function approveScope(s) {
  if (!confirm(`Approve scope v${s.version}? The rules shown above will become enforceable.`)) return;
  try {
    await api("POST", `/operations/${state.selected.id}/scopes/${s.version}/approve`,
      { preview_hash: s.preview_hash, acknowledge_broad: $("scope-ack").checked });
    toast(`Scope v${s.version} approved`);
    await refresh();
    showScope(s.version);
  } catch (e) { toast(`Approval refused: ${e.message}`); }
}

// ------------------------------------------------------------------ actions
async function killAgent(agent, mode) {
  const what = mode === "network" ? "cut the network of" : "kill";
  if (!confirm(`Really ${what} ${agent.name}?`)) return;
  try {
    const r = await api("POST", `/agents/${agent.id}/kill`, { mode, reason: "dashboard" });
    toast(`${agent.name}: ${summarize(r)}`);
  } catch (e) { toast(`Kill switch failed: ${e.message}`); }
  await refresh();
}

async function killOperation() {
  const op = state.selected;
  if (!confirm(`Kill every agent of ${op.name}? Network is cut first, then processes are stopped.`)) return;
  try {
    const r = await api("POST", `/operations/${op.id}/kill`, { mode: "full", reason: "dashboard" });
    toast(`${op.name}: ${summarize(r)}`);
  } catch (e) { toast(`Kill switch failed: ${e.message}`); }
  await refresh();
}

function summarize(report) {
  const steps = Object.values(report.agents).flatMap((a) => Object.entries(a.steps));
  const failed = steps.filter(([, st]) => !st.ok).map(([name]) => name);
  return failed.length ? `incomplete (${failed.join(", ")})` : `done in ${report.total_ms} ms`;
}

async function ingest() {
  try {
    const r = await api("POST", `/operations/${state.selected.id}/audit/ingest`);
    toast(`Ingested: ${Object.entries(r).map(([k, v]) => `${k} ${v}`).join(", ") || "no sandboxes"}`);
  } catch (e) { toast(`Ingestion failed: ${e.message}`); }
  await refresh();
}

async function verifyChain() {
  try {
    const r = await api("GET", "/audit/verify");
    $("verify-status").textContent = r.ok
      ? `intact · ${r.events} events · ${r.streams} streams · ${r.checkpoints} checkpoints`
      : `PROBLEMS: ${r.problems.slice(0, 3).join("; ")}`;
    $("verify-status").className = r.ok ? "muted" : "error";
  } catch (e) { $("verify-status").textContent = e.message; }
}

async function checkpoint() {
  try {
    const r = await api("POST", "/audit/checkpoint");
    toast(`Checkpoint over ${r.streams} streams`);
  } catch (e) { toast(`Checkpoint failed: ${e.message}`); }
}

// ------------------------------------------------------------------ events
async function loadEvents() {
  const params = new URLSearchParams({ limit: "300" });
  if (state.selected) params.set("operation_id", state.selected.id);
  const events = await api("GET", `/events?${params}`);
  const types = new Set(events.map((e) => e.event_type).filter(Boolean));
  const typeSel = $("f-type");
  for (const t of [...types].sort()) {
    if (![...typeSel.options].some((o) => o.value === t)) typeSel.append(el("option", { value: t, text: t }));
  }
  const fd = $("f-decision").value, ft = typeSel.value;
  const shown = events.filter((e) => e.redacted || ((!fd || e.decision === fd) && (!ft || e.event_type === ft)));
  $("events-scope").textContent = state.selected ? `Operation ${state.selected.name}` : "All visible customers";
  $("events").replaceChildren(...shown.slice(0, 200).map((e) => e.redacted
    ? el("tr", {}, el("td", { colspan: "7", class: "muted", text: `event #${e.seq} erased under retention` }))
    : el("tr", { class: e.decision && e.decision.startsWith("Deny") ? "deny" : "" },
      el("td", { text: e.timestamp.replace("T", " ").slice(0, 19) }), el("td", { text: e.event_type }),
      el("td", {}, badge(e.decision)), el("td", { text: e.agent_id }), el("td", { text: e.target }),
      el("td", { text: e.reason }), el("td", { text: e.scope_version }))));
}

// ------------------------------------------------------------------ wiring
document.addEventListener("DOMContentLoaded", () => {
  $("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("login-error").textContent = "";
    try { await signIn($("token").value.trim()); $("token").value = ""; }
    catch (e) { state.token = null; $("login-error").textContent = `Sign-in failed: ${e.message}`; }
  });
  $("logout").addEventListener("click", signOut);
  $("kill-op").addEventListener("click", killOperation);
  $("ingest").addEventListener("click", ingest);
  $("verify").addEventListener("click", verifyChain);
  $("checkpoint").addEventListener("click", checkpoint);
  $("scope-close").addEventListener("click", () => { $("scope-detail").hidden = true; });
  for (const id of ["f-decision", "f-type"]) $(id).addEventListener("change", () => loadEvents().catch(() => {}));
  const saved = sessionStorage.getItem("redline-token");
  if (saved) signIn(saved).catch(() => signOut());
});
