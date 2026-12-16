const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
let me = null, es = null, jobId = null, running = false, hits = [];
let gatePolicy = {};

const toast = (msg, kind = "") => {
  const el = document.createElement("div");
  el.className = "toast " + kind;
  el.textContent = msg;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), 4200);
};

const api = async (path, opts = {}) => {
  const r = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail || `HTTP ${r.status}`);
  return data;
};

/* ── auth ─────────────────────────────────────────────────────────── */
let mode = "login";
$$(".tab").forEach(t => t.onclick = () => {
  mode = t.dataset.mode;
  $$(".tab").forEach(x => x.classList.toggle("active", x === t));
  $("#auth-submit").textContent = mode === "login" ? "Sign in" : "Create account";
});

$("#auth-form").onsubmit = async e => {
  e.preventDefault();
  const username = $("#au").value.trim(), password = $("#ap").value;
  try {
    const data = await api(`/api/auth/${mode}`, {
      method: "POST", body: JSON.stringify({ username, password }),
    });
    me = data.user;
    boot();
    toast(mode === "login" ? "Signed in." : "Account created.");
  } catch (err) { toast(err.message, "err"); }
};

$("#logout-btn").onclick = async () => {
  await api("/api/auth/logout", { method: "POST" });
  location.reload();
};

/* ── navigation ───────────────────────────────────────────────────── */
const TITLES = {
  gate: ["Gate", "Authorized checks"],
  proxy: ["Proxy Checker", "Validate checking"],
  stats: ["Statistics", "Ledger"],
  packages: ["Credits", "Top-up packages"],
  config: ["Configuration", "Network settings"],
  admin: ["Admin Panel", "Tokens, balances, audit"],
};

$$(".nav-item").forEach(btn => btn.onclick = () => {
  $$(".nav-item").forEach(b => b.classList.toggle("active", b === btn));
  $$(".view").forEach(v => v.classList.toggle("active", v.id === "view-" + btn.dataset.view));
  const [t, s] = TITLES[btn.dataset.view] || ["", ""];
  $("#view-title").textContent = t;
  $("#view-sub").textContent = s;
  if (btn.dataset.view === "stats") loadStats();
  if (btn.dataset.view === "admin") loadAdmin();
});

/* ── top-up ───────────────────────────────────────────────────────── */
$("#topup-btn").onclick = () => { $("#topup-modal").classList.add("open"); $("#redeem-token").focus(); };
$$("[data-close]").forEach(b => b.onclick = () => {
  $("#topup-modal").classList.remove("open");
  $("#redeem-msg").textContent = "";
  $("#redeem-token").value = "";
});

$("#redeem-btn").onclick = async () => {
  const token = $("#redeem-token").value.trim().toUpperCase();
  if (!token) return;
  try {
    const data = await api("/api/tokens/redeem", { method: "POST", body: JSON.stringify({ token }) });
    setBalance(data.credits);
    $("#redeem-msg").textContent = data.message;
    toast(data.added ? `${data.added} credits added.` : "Balance restored.");
  } catch (err) {
    $("#redeem-msg").textContent = err.message;
    toast(err.message, "err");
  }
};

/* ── balance ──────────────────────────────────────────────────────── */
const setBalance = n => { $("#balance").textContent = n ?? 0; };

/* ── cards ────────────────────────────────────────────────────────── */
const cardLines = () => $("#cards").value.split("\n").map(l => l.trim()).filter(l => l && l.includes("|"));

const syncCount = () => {
  const n = cardLines().length;
  $("#card-count").textContent = `${n} / 200`;
  $("#card-count").style.color = n > 200 ? "var(--bad)" : "";
};

$("#cards").oninput = syncCount;
$("#clear-cards").onclick = () => { $("#cards").value = ""; syncCount(); };

$("#file").onchange = async e => {
  const f = e.target.files[0];
  if (!f) return;
  if (!f.name.toLowerCase().endsWith(".txt")) return toast("Only .txt files accepted.", "err");
  const fd = new FormData();
  fd.append("file", f);
  const r = await fetch("/api/upload", { method: "POST", body: fd, credentials: "same-origin" });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) return toast(data.detail || "Upload failed.", "err");
  const existing = new Set(cardLines());
  data.cards.forEach(c => existing.add(c));
  $("#cards").value = [...existing].join("\n");
  syncCount();
  toast(`${data.count} records loaded.`);
  e.target.value = "";
};

/* ── gate policy guard ────────────────────────────────────────────── */
const gateOf = () => gatePolicy[$("#gate").value];
const readyCount = () => parseInt($("#px-ready").textContent || "0", 10) || 0;

function refreshGuard() {
  const policy = gateOf();
  const need = policy === "required";
  const unknown = policy === undefined;
  const ready = readyCount();
  const blocked = need && ready === 0;

  const btn = $("#start-btn");
  btn.disabled = blocked || unknown || running;
  btn.title = blocked ? "This gate needs at least 1 READY proxy" : "";

  const note = $("#gate-policy");
  if (unknown) {
    note.className = "hint";
    note.textContent = "Loading gate policy…";
  } else if (blocked) {
    note.className = "hint warn";
    note.textContent = "Proxies only — load and check a list before starting.";
  } else if (!need) {
    note.className = "hint";
    note.textContent = "Runs on the direct connection — proxies not used.";
  } else {
    note.className = "hint";
    note.textContent = `${ready} ready exits.`;
  }
}

/* ── gates ────────────────────────────────────────────────────────── */
let gates = [];
async function loadGates() {
  gates = await api("/api/gates");
  gatePolicy = Object.fromEntries(gates.map(g => [g.id, g.proxy_policy || "required"]));
  $("#gate").innerHTML = gates.map(g => `<option value="${g.id}">${g.label}</option>`).join("");
  const g = gates[0];
  $("#gate-badge").textContent = g ? g.label : "—";
  $("#gate-hint").textContent = g ? g.env : "";
  refreshGuard();
}
$("#gate").onchange = () => {
  const g = gates.find(x => x.id === $("#gate").value);
  $("#gate-badge").textContent = g ? g.label : "—";
  $("#gate-hint").textContent = g ? g.env : "";
  refreshGuard();
};

/* ── stats ────────────────────────────────────────────────────────── */
const counters = { approved: 0, threeds: 0, declined: 0, errors: 0, checked: 0 };
function paintCounters() {
  $("#s-approved").textContent = counters.approved;
  $("#s-threeds").textContent = counters.threeds;
  $("#s-declined").textContent = counters.declined;
  $("#s-errors").textContent = counters.errors;
  $("#s-checked").textContent = counters.checked;
}
function resetCounters() {
  Object.keys(counters).forEach(k => counters[k] = 0);
  paintCounters();
  $("#bar").style.width = "0%";
  $("#progress-pct").textContent = "0%";
  $("#progress-label").textContent = "Idle";
  $("#results").innerHTML = '<p class="empty">No results yet.</p>';
  hits = [];
}

async function loadStats() {
  try {
    const s = await api("/api/stats");
    $("#l-approved").textContent = s.approved;
    $("#l-threeds").textContent = s.threeds;
    $("#l-declined").textContent = s.declined;
    $("#l-errors").textContent = s.errors;
    $("#l-checked").textContent = s.checked;
    setBalance(s.credits);
    const tx = await api("/api/transactions");
    $("#tx-list").innerHTML = tx.length
      ? tx.map(t => `<div class="res"><div class="tag ${t.delta > 0 ? "APPROVED" : "DECLINED"}">${t.delta > 0 ? "+" + t.delta : t.delta}</div>
          <div><div class="cc">${t.reason}</div><div class="meta">${t.created_at} · bal ${t.balance_after}</div></div></div>`).join("")
      : '<p class="empty">No transactions.</p>';
  } catch (e) { toast(e.message, "err"); }
}

/* ── results ──────────────────────────────────────────────────────── */
function pushResult(r) {
  const box = $("#results");
  if (box.querySelector(".empty")) box.innerHTML = "";
  const row = document.createElement("div");
  row.className = "res";
  row.innerHTML = `<div class="tag ${r.status}">${r.status}</div>
    <div><div class="cc">${r.card}</div>
    <div class="meta">${r.response || "-"}</div></div>`;
  box.prepend(row);
  if (["APPROVED", "3DS"].includes(r.status)) hits.push(r.card);
}

$("#copy-hits").onclick = () => {
  if (!hits.length) return toast("No hits yet.", "warn");
  navigator.clipboard.writeText(hits.join("\n"));
  toast(`${hits.length} hits copied.`);
};
$("#dl-hits").onclick = () => {
  if (!hits.length) return toast("No hits yet.", "warn");
  const blob = new Blob([hits.join("\n")], { type: "text/plain" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "hits.txt";
  a.click();
  URL.revokeObjectURL(a.href);
};

/* ── run ──────────────────────────────────────────────────────────── */
$("#start-btn").onclick = async () => {
  const cards = cardLines();
  if (!cards.length) return toast("Add cc first.", "err");
  if (cards.length > 200) return toast("Maximum 200 records per batch.", "err");
  if (gateOf() === "required" && readyCount() === 0) {
    toast("This gate runs on proxies only — check a list first.", "err");
    $$(".nav-item").find(b => b.dataset.view === "proxy").click();
    return;
  }

  resetCounters();
  try {
    const data = await api("/api/jobs", {
      method: "POST",
      body: JSON.stringify({ gate: $("#gate").value, cards: cards.join("\n"), extra_site: $("#extra-site").value }),
    });
    jobId = data.job_id;
    running = true;
    $("#stop-btn").disabled = false;
    $("#live-ind").classList.add("on");
    $("#progress-label").textContent = data.route === "direct"
      ? "Running — direct connection"
      : `Running — ${data.live_proxies} live exits`;
    refreshGuard();
    toast("Processing started.");
  } catch (err) {
    toast(err.message, "err");
    if (err.message.toLowerCase().includes("proxy")) {
      $$(".nav-item").find(b => b.dataset.view === "proxy").click();
    }
  }
};

$("#stop-btn").onclick = async () => {
  if (!jobId) return;
  await api(`/api/jobs/${jobId}/stop`, { method: "POST" }).catch(() => {});
  toast("Stop requested.", "warn");
};

/* ── proxy checker ────────────────────────────────────────────────── */
const px = { submitted: 0, live: 0, us: 0, ready: 0, settled: 0 };

function paintPx() {
  $("#px-sub").textContent = px.submitted;
  $("#px-live").textContent = px.live;
  $("#px-us").textContent = px.us;
  $("#px-ready").textContent = px.ready;
  const pct = px.submitted ? Math.min(100, Math.round((px.settled / px.submitted) * 100)) : 0;
  $("#px-bar").style.width = pct + "%";
  refreshGuard();
}

$("#px-check").onclick = async () => {
  const text = $("#proxies").value;
  if (!text.trim()) return toast("Paste proxies first.", "err");
  px.submitted = px.live = px.us = px.ready = px.settled = 0;
  paintPx();
  $("#px-check").disabled = true;
  $("#px-status").textContent = "checking";
  try {
    const data = await api("/api/proxies", {
      method: "POST",
      body: JSON.stringify({ text, proxy_type: $("#proxy-type").value }),
    });
    px.submitted = data.stats.submitted;
    px.live = data.stats.live;
    px.us = data.stats.us;
    px.ready = data.count;
    px.settled = px.submitted;
    paintPx();
    $("#proxies").value = data.live.join("\n");
    $("#px-status").textContent = data.count ? "ready" : "none passed";
    toast(data.count ? `${data.count} live proxies pushed to checker.` : "No proxies passed the gates.", data.count ? "" : "err");
  } catch (err) {
    toast(err.message, "err");
    $("#px-status").textContent = "error";
  } finally {
    $("#px-check").disabled = false;
    setTimeout(() => { $("#px-bar").style.width = "0%"; }, 900);
  }
};
$("#px-clear").onclick = () => {
  $("#proxies").value = "";
  px.ready = 0;
  paintPx();
  $("#px-status").textContent = "idle";
};

/* ── packages ─────────────────────────────────────────────────────── */
async function loadPackages() {
  const pk = await api("/api/packages");
  $("#price-grid").innerHTML = pk.map((p, i) => `
    <div class="price ${i === 1 ? "hot" : ""}">
      <small>PACKAGE</small><b>${p.credits.toLocaleString()}</b>
      <div class="amt">$${p.price.toFixed(2)}</div>
      <div class="cta">Contact @HeavyDuty4</div>
    </div>`).join("");
}

/* ── admin ────────────────────────────────────────────────────────── */
async function loadAdmin() {
  if (!me || me.role !== "admin") return;
  await loadTokenTable();
  const users = await api("/api/admin/users");
  $("#adj-user").innerHTML = users.map(u =>
    `<option value="${u.id}">${u.username} (${u.credits})</option>`).join("");
}

async function loadTokenTable() {
  const q = $("#tok-search").value.trim();
  const status = $("#tok-filter").value;
  const rows = await api(`/api/admin/tokens?q=${encodeURIComponent(q)}&status=${status}`);
  $("#tok-table tbody").innerHTML = rows.map(t => `
    <tr>
      <td><code>${t.token}</code></td>
      <td>${t.credits}</td>
      <td>${t.username || "—"}</td>
      <td>${t.config || "—"}</td>
      <td>${t.created_at}</td>
      <td>${t.redeemed_at || "—"}</td>
      <td><span class="st ${t.status}">${t.status}</span></td>
      <td>${["AVAILABLE", "ACTIVE"].includes(t.status)
        ? `<button class="btn ghost sm" data-revoke="${t.token}">Revoke</button>` : ""}</td>
    </tr>`).join("") || '<tr><td colspan="8" class="muted">No tokens.</td></tr>';
  $$("[data-revoke]").forEach(b => b.onclick = async () => {
    await api(`/api/admin/tokens/${b.dataset.revoke}/revoke`, { method: "POST" });
    toast("Token revoked.");
    loadTokenTable();
  });
}
$("#tok-search").oninput = () => clearTimeout(window._t) || (window._t = setTimeout(loadTokenTable, 300));
$("#tok-filter").onchange = loadTokenTable;

$("#gen-btn").onclick = async () => {
  try {
    const data = await api("/api/admin/tokens", {
      method: "POST",
      body: JSON.stringify({ package: +$("#gen-package").value, config: $("#gen-config").value || null }),
    });
    $("#token-out").classList.remove("hidden");
    $("#token-value").textContent = data.token;
    toast("Token generated.");
    loadTokenTable();
  } catch (err) { toast(err.message, "err"); }
};
$("#copy-token").onclick = () => {
  navigator.clipboard.writeText($("#token-value").textContent);
  toast("Token copied.");
};
$("#adj-btn").onclick = async () => {
  try {
    await api("/api/admin/credits", {
      method: "POST",
      body: JSON.stringify({ user_id: +$("#adj-user").value, amount: +$("#adj-amount").value }),
    });
    toast("Balance updated.");
    loadAdmin();
  } catch (err) { toast(err.message, "err"); }
};

/* ── realtime ─────────────────────────────────────────────────────── */
function connect() {
  if (es) es.close();
  es = new EventSource("/api/stream");
  es.addEventListener("balance", e => setBalance(JSON.parse(e.data).credits));
  es.addEventListener("stats", e => {
    const d = JSON.parse(e.data);
    counters.approved = d.approved; counters.threeds = d.threeds;
    counters.declined = d.declined; counters.errors = d.errors; counters.checked = d.done;
    paintCounters();
    setBalance(d.credits);
    const pct = d.total ? Math.round((d.done / d.total) * 100) : 0;
    $("#bar").style.width = pct + "%";
    $("#progress-pct").textContent = pct + "%";
  });
  es.addEventListener("result", e => pushResult(JSON.parse(e.data)));
  es.addEventListener("status", e => {
    const d = JSON.parse(e.data);
    if (d.state === "insufficient") toast("Credits exhausted — run stopped.", "warn");
    if (["completed", "stopped", "insufficient"].includes(d.state)) {
      running = false; jobId = null;
      $("#stop-btn").disabled = true;
      $("#live-ind").classList.remove("on");
      $("#progress-label").textContent = d.state === "completed" ? "Completed" : "Stopped";
      if (d.state === "completed") $("#bar").style.width = "100%";
      refreshGuard();
      toast(d.state === "completed" ? "Processing completed." : "Processing stopped.", d.state === "completed" ? "" : "warn");
    }
  });
  es.addEventListener("proxy", e => {
    const d = JSON.parse(e.data);
    if (d.state === "pending") px.submitted++;
    else if (d.state === "live") px.live++;
    else if (d.state === "us") px.us++;
    else if (d.state === "ready") px.ready++;
    if (["dead", "filtered", "ready"].includes(d.state)) px.settled++;
    paintPx();
  });
  es.addEventListener("proxies", e => {
    const d = JSON.parse(e.data);
    px.ready = d.count;
    paintPx();
  });
  es.onerror = () => setTimeout(connect, 4000);
}

/* ── boot ─────────────────────────────────────────────────────────── */
async function boot() {
  $("#auth").classList.add("hidden");
  $("#app").classList.remove("hidden");
  document.body.classList.toggle("is-admin", me.role === "admin");
  $$(".admin-only").forEach(e => e.style.display = me.role === "admin" ? "" : "none");
  setBalance(me.credits);
  resetCounters();
  await loadGates();
  await loadPackages();
  const saved = await api("/api/proxies");
  $("#proxies").value = saved.proxies.join("\n");
  $("#proxy-type").value = saved.proxy_type;
  px.ready = saved.proxies.length;     // saved list is already validated
  paintPx();
  refreshGuard();
  connect();
}

(async () => {
  try {
    me = await api("/api/me");
    boot();
  } catch {
    $("#auth").classList.remove("hidden");
  }
})();