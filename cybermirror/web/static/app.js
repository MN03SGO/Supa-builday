"use strict";

const $ = (id) => document.getElementById(id);
const state = { config: null, token: null, audits: [], selected: null, generation: 0 };
const severityOrder = ["critical", "high", "medium", "low", "informational"];
const severityLabels = { critical: "Crítico", high: "Alto", medium: "Medio", low: "Bajo", informational: "Info" };

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function setError(id, message) {
  const target = $(id);
  target.textContent = message || "";
  target.hidden = !message;
}

function dateLabel(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Fecha no disponible";
  return new Intl.DateTimeFormat("es-SV", { dateStyle: "medium", timeStyle: "short" }).format(date);
}

function findingsOf(audit) {
  return audit && audit.report && Array.isArray(audit.report.findings) ? audit.report.findings.filter((item) => item && typeof item === "object") : [];
}

function setSignedIn(signedIn) {
  $("login-view").hidden = signedIn;
  $("dashboard").hidden = !signedIn;
  $("logout").hidden = !signedIn;
  $("status-dot").classList.toggle("online", signedIn);
  $("status-label").textContent = signedIn ? "Sesión activa" : "Sin sesión";
  if (!signedIn) {
    $("email").value = "";
    $("password").value = "";
  }
}

function clearSession(message) {
  state.generation += 1;
  state.token = null;
  state.audits = [];
  state.selected = null;
  $("audit-list").replaceChildren();
  $("findings-list").replaceChildren();
  $("finding-search").value = "";
  $("severity-filter").value = "all";
  $("detail-content").hidden = true;
  $("detail-empty").hidden = false;
  setSignedIn(false);
  setError("login-error", message || "");
  setError("dashboard-error", "");
}

async function login(event) {
  event.preventDefault();
  if (!state.config) return;
  const email = $("email").value.trim();
  const password = $("password").value;
  const button = $("login-button");
  const attempt = ++state.generation;
  button.disabled = true;
  setError("login-error", "");
  try {
    const response = await fetch(`${state.config.url}/auth/v1/token?grant_type=password`, {
      method: "POST", credentials: "omit", cache: "no-store",
      headers: { apikey: state.config.key, "Content-Type": "application/json" },
      body: JSON.stringify({ email, password })
    });
    if (!response.ok) throw new Error("auth");
    const data = await response.json();
    if (typeof data.access_token !== "string" || !data.access_token) throw new Error("auth");
    if (attempt !== state.generation) return;
    state.token = data.access_token;
    $("password").value = "";
    setSignedIn(true);
    await refreshAudits();
  } catch (_) {
    if (attempt === state.generation) setError("login-error", "No se pudo iniciar sesión. Revisa el correo, la contraseña y la conexión.");
  } finally {
    $("password").value = "";
    button.disabled = false;
  }
}

async function logout() {
  const token = state.token;
  const config = state.config;
  clearSession();
  if (!token || !config) return;
  try {
    const response = await fetch(`${config.url}/auth/v1/logout?scope=local`, {
      method: "POST", credentials: "omit", cache: "no-store", headers: { apikey: config.key, Authorization: `Bearer ${token}` }
    });
    if (!response.ok) throw new Error("logout");
  } catch (_) {
    setError("login-error", "Se cerró la sesión en esta página, pero no se pudo confirmar el cierre en Supabase.");
  }
}

async function refreshAudits() {
  if (!state.token || !state.config) return;
  const attempt = state.generation;
  const button = $("refresh");
  button.disabled = true;
  setError("dashboard-error", "");
  try {
    const params = new URLSearchParams({ select: "id,created_at,report", order: "created_at.desc", limit: "20" });
    const response = await fetch(`${state.config.url}/rest/v1/audits?${params}`, {
      credentials: "omit", cache: "no-store", headers: { apikey: state.config.key, Authorization: `Bearer ${state.token}` }
    });
    if (attempt !== state.generation) return;
    if (response.status === 401) {
      clearSession("Supabase rechazó la sesión o el acceso. Inicia sesión nuevamente y revisa los permisos si el problema continúa.");
      return;
    }
    if (!response.ok) throw new Error("request");
    const data = await response.json();
    if (!Array.isArray(data)) throw new Error("response");
    if (attempt !== state.generation) return;
    state.audits = data.filter((item) => item && typeof item === "object" && item.report && typeof item.report === "object" && !Array.isArray(item.report));
    state.selected = state.audits.find((item) => String(item.id) === String(state.selected && state.selected.id)) || state.audits[0] || null;
    render();
  } catch (_) {
    if (attempt === state.generation) setError("dashboard-error", "No se pudieron cargar las auditorías. Revisa la conexión y la configuración de Supabase.");
  } finally {
    button.disabled = false;
  }
}

function renderHistory() {
  const list = $("audit-list");
  list.replaceChildren();
  $("audit-count").textContent = String(state.audits.length).padStart(2, "0");
  $("empty-audits").hidden = state.audits.length > 0;
  for (const audit of state.audits) {
    const button = element("button", "audit-item" + (state.selected === audit ? " selected" : ""));
    button.type = "button";
    button.setAttribute("aria-pressed", state.selected === audit ? "true" : "false");
    const top = element("div", "audit-top");
    top.append(element("strong", "", audit.report.target || "Objetivo no disponible"), element("span", "", `#${audit.id}`));
    const bottom = element("div", "audit-bottom");
    bottom.append(element("span", "", dateLabel(audit.created_at)), element("span", "", `${findingsOf(audit).length} hallazgos`));
    button.append(top, bottom);
    button.addEventListener("click", () => { state.selected = audit; render(); });
    list.append(button);
  }
}


function filterFindings(findings, query, severity) {
  const needle = query.trim().toLocaleLowerCase("es");
  return findings.filter((finding) => {
    if (severity !== "all" && finding.severity !== severity) return false;
    if (!needle) return true;
    return [finding.title, finding.description, finding.evidence, finding.remediation, finding.module]
      .some((value) => typeof value === "string" && value.toLocaleLowerCase("es").includes(needle));
  });
}

function renderFindings() {
  const audit = state.selected;
  $("download").disabled = !audit;
  $("detail-empty").hidden = Boolean(audit);
  $("detail-content").hidden = !audit;
  const list = $("findings-list");
  list.replaceChildren();
  if (!audit) return;
  $("detail-target").textContent = audit.report.target || "Objetivo no disponible";
  $("detail-date").textContent = `Auditoría #${audit.id} · ${dateLabel(audit.created_at)}`;
  const allFindings = findingsOf(audit);
  const findings = filterFindings(allFindings, $("finding-search").value, $("severity-filter").value).sort((a, b) => {
    const rank = (value) => severityOrder.includes(value) ? severityOrder.indexOf(value) : severityOrder.length;
    return rank(a.severity) - rank(b.severity);
  });
  $("findings-count").textContent = findings.length === allFindings.length ? `${findings.length} EN TOTAL` : `${findings.length} DE ${allFindings.length}`;
  if (!findings.length) list.append(element("p", "panel-description", allFindings.length ? "Ningún hallazgo coincide con los filtros." : "Este informe no contiene hallazgos."));
  for (const finding of findings) {
    const severity = severityOrder.includes(finding.severity) ? finding.severity : "unknown";
    const card = element("article", "finding");
    const summary = element("div", "finding-summary");
    summary.append(element("span", `severity ${severity}`, severityLabels[severity] || "Sin clasificar"), element("strong", "", finding.title || "Hallazgo sin título"));
    card.append(summary);
    if (finding.module) card.append(element("p", "finding-module", `MÓDULO  /  ${finding.module}`));
    if (finding.description) card.append(element("p", "", finding.description));
    if (finding.evidence) card.append(element("p", "evidence", `EVIDENCIA  /  ${finding.evidence}`));
    if (finding.remediation) card.append(element("p", "remediation", `↳ ${finding.remediation}`));
    list.append(card);
  }
  const errors = Array.isArray(audit.report.errors) ? audit.report.errors.filter((item) => item && typeof item === "object") : [];
  const box = $("module-errors");
  box.replaceChildren();
  box.hidden = !errors.length;
  if (errors.length) {
    box.append(element("strong", "", "Errores de módulo"));
    for (const error of errors) box.append(element("p", "", `${error.module || "Módulo"}: ${error.message || "Error no especificado"}`));
  }
}

function render() {
  $("metric-audits").textContent = String(state.audits.length).padStart(2, "0");
  const selectedFindings = findingsOf(state.selected);
  $("metric-findings").textContent = state.selected ? String(selectedFindings.length).padStart(2, "0") : "—";
  $("metric-high").textContent = state.selected ? String(selectedFindings.filter((item) => item.severity === "high" || item.severity === "critical").length).padStart(2, "0") : "—";
  $("metric-last").textContent = state.audits.length ? dateLabel(state.audits[0].created_at) : "—";
  renderHistory();
  renderFindings();
}

function download() {
  if (!state.selected) return;
  const blob = new Blob([JSON.stringify(state.selected.report, null, 2) + "\n"], { type: "application/json" });
  const objectUrl = URL.createObjectURL(blob);
  const link = element("a");
  link.href = objectUrl;
  const id = String(state.selected.id).replace(/[^0-9]/g, "") || "informe";
  link.download = `cybermirror-${id}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

async function start() {
  $("login-button").disabled = true;
  $("login-form").addEventListener("submit", login);
  $("logout").addEventListener("click", logout);
  $("refresh").addEventListener("click", refreshAudits);
  $("download").addEventListener("click", download);
  $("finding-search").addEventListener("input", renderFindings);
  $("severity-filter").addEventListener("change", renderFindings);
  try {
    const response = await fetch("/config.json", { cache: "no-store" });
    if (!response.ok) throw new Error("configuration");
    const data = await response.json();
    const url = new URL(data.url);
    if (url.protocol !== "https:" || typeof data.key !== "string" || !data.key) throw new Error("configuration");
    state.config = { url: url.origin, key: data.key };
    $("login-button").disabled = false;
  } catch (_) {
    setError("login-error", "No se pudo cargar la configuración de Supabase. Revisa el servidor local y el archivo .env.");
  }
}

start();
