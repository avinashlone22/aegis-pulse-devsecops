const API_BASE_URL = "https://twr0lsjb01.execute-api.eu-west-1.amazonaws.com";

const SIMULATED_INCIDENTS = [
  { title: "API Gateway p99 latency spike", service: "api-gateway", severity: "SEV-1" },
  { title: "Lambda cold start duration elevated", service: "aws-lambda", severity: "SEV-2" },
  { title: "CloudFront cache hit ratio dropped", service: "cloudfront-oac", severity: "SEV-2" },
  { title: "IAM unused policy review flagged", service: "iam-security", severity: "SEV-3" },
  { title: "DynamoDB throttled read check", service: "dynamodb", severity: "SEV-1" }
];

let authMode = "login";
let session = JSON.parse(sessionStorage.getItem("aegis_session") || "null");
let allIncidents = [];

const $ = (id) => document.getElementById(id);

function setMsg(el, text, isError = false) {
  el.textContent = text;
  el.className = `status-msg ${isError ? "status-err" : "status-ok"}`;
}

async function apiFetch(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (session?.token) headers.Authorization = `Bearer ${session.token}`;
  const res = await fetch(`${API_BASE_URL}${path}`, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

async function checkHealth() {
  const pill = $("api-status-pill");
  const out = $("health-output");
  try {
    const data = await apiFetch("/health");
    pill.textContent = `API: ${data.status}`;
    pill.className = "pill pill-ok";
    if (out) out.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    pill.textContent = "API: Unreachable";
    pill.className = "pill pill-danger";
    if (out) out.textContent = err.message;
  }
}

function updateUI() {
  const loggedIn = Boolean(session?.token);
  $("auth-section").classList.toggle("hidden", loggedIn);
  $("dashboard-section").classList.toggle("hidden", !loggedIn);
  $("logout-btn").classList.toggle("hidden", !loggedIn);
  $("user-badge").classList.toggle("hidden", !loggedIn);
  if (loggedIn) {
    $("user-badge").textContent = `${session.username} · ${session.role.toUpperCase()}`;
    loadIncidents();
  }
}

function renderIncidents() {
  const sevFilter = $("filter-severity").value;
  const statusFilter = $("filter-status").value;
  const filtered = allIncidents.filter((inc) => {
    const okSev = sevFilter === "ALL" || inc.severity === sevFilter;
    const okStatus = statusFilter === "ALL" || inc.status === statusFilter;
    return okSev && okStatus;
  });

  $("kpi-total").textContent = allIncidents.length;
  $("kpi-open").textContent = allIncidents.filter((i) => i.status === "OPEN").length;
  $("kpi-sev1").textContent = allIncidents.filter((i) => i.severity === "SEV-1").length;

  const tbody = $("incidents-tbody");
  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted center">No incidents match this view.</td></tr>';
    return;
  }

  const isAdmin = session?.role === "admin";
  tbody.innerHTML = filtered
    .map((inc) => {
      const sevClass = inc.severity === "SEV-1" ? "pill-danger" : inc.severity === "SEV-2" ? "pill-warn" : "pill-muted";
      const stClass = inc.status === "OPEN" ? "pill-warn" : "pill-ok";
      const nextStatus = inc.status === "OPEN" ? "MITIGATED" : "OPEN";
      const actions = isAdmin
        ? `<div class="actions-cell">
             <button class="btn btn-ghost btn-sm" data-toggle="${inc.sk}" data-next="${nextStatus}">
               Mark ${nextStatus === "MITIGATED" ? "Mitigated" : "Open"}
             </button>
             <button class="btn btn-danger btn-sm" data-delete="${inc.sk}">Delete</button>
           </div>`
        : '<span class="muted">Admin only</span>';
      return `<tr>
        <td><code>${inc.id}</code></td>
        <td>${inc.title}</td>
        <td>${inc.service}</td>
        <td><span class="pill ${sevClass}">${inc.severity}</span></td>
        <td><span class="pill ${stClass}">${inc.status}</span></td>
        <td>${inc.created_by}</td>
        <td>${actions}</td>
      </tr>`;
    })
    .join("");
}

async function loadIncidents() {
  try {
    const data = await apiFetch("/incidents");
    allIncidents = data.incidents || [];
    renderIncidents();
  } catch (err) {
    setMsg($("inc-message"), err.message, true);
  }
}

$("tab-login").addEventListener("click", () => {
  authMode = "login";
  $("tab-login").classList.add("active");
  $("tab-register").classList.remove("active");
  $("role-group").classList.add("hidden");
  $("auth-submit-btn").textContent = "Sign In";
  setMsg($("auth-message"), "");
});

$("tab-register").addEventListener("click", () => {
  authMode = "register";
  $("tab-register").classList.add("active");
  $("tab-login").classList.remove("active");
  $("role-group").classList.remove("hidden");
  $("auth-submit-btn").textContent = "Create Account";
  setMsg($("auth-message"), "");
});

$("auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $("auth-username").value.trim();
  const password = $("auth-password").value;
  const role = $("auth-role").value;
  try {
    const endpoint = authMode === "login" ? "/login" : "/register";
    const payload = authMode === "login" ? { username, password } : { username, password, role };
    const data = await apiFetch(endpoint, { method: "POST", body: JSON.stringify(payload) });
    session = { username: data.username, role: data.role, token: data.token };
    sessionStorage.setItem("aegis_session", JSON.stringify(session));
    setMsg($("auth-message"), "");
    updateUI();
  } catch (err) {
    setMsg($("auth-message"), err.message, true);
  }
});

$("logout-btn").addEventListener("click", () => {
  session = null;
  sessionStorage.removeItem("aegis_session");
  updateUI();
});

$("incident-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const title = $("inc-title").value.trim();
  const service = $("inc-service").value;
  const severity = $("inc-severity").value;
  try {
    await apiFetch("/incidents", {
      method: "POST",
      body: JSON.stringify({ title, service, severity })
    });
    $("inc-title").value = "";
    setMsg($("inc-message"), "Incident logged to DynamoDB.");
    await loadIncidents();
  } catch (err) {
    setMsg($("inc-message"), err.message, true);
  }
});

$("simulate-btn").addEventListener("click", async () => {
  const sample = SIMULATED_INCIDENTS[Math.floor(Math.random() * SIMULATED_INCIDENTS.length)];
  try {
    await apiFetch("/incidents", { method: "POST", body: JSON.stringify(sample) });
    setMsg($("inc-message"), `Simulated: ${sample.title}`);
    await loadIncidents();
  } catch (err) {
    setMsg($("inc-message"), err.message, true);
  }
});

$("incidents-tbody").addEventListener("click", async (e) => {
  const toggleBtn = e.target.closest("[data-toggle]");
  const delBtn = e.target.closest("[data-delete]");
  try {
    if (toggleBtn) {
      await apiFetch("/incidents", {
        method: "PATCH",
        body: JSON.stringify({ sk: toggleBtn.dataset.toggle, status: toggleBtn.dataset.next })
      });
      await loadIncidents();
    } else if (delBtn) {
      await apiFetch("/incidents", {
        method: "DELETE",
        body: JSON.stringify({ sk: delBtn.dataset.delete })
      });
      await loadIncidents();
    }
  } catch (err) {
    setMsg($("inc-message"), err.message, true);
  }
});

$("filter-severity").addEventListener("change", renderIncidents);
$("filter-status").addEventListener("change", renderIncidents);
$("refresh-btn").addEventListener("click", loadIncidents);
$("ping-health-btn").addEventListener("click", checkHealth);

checkHealth();
updateUI();
