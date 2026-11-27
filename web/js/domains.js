PG.shell("domains.html");
const $ = (id) => document.getElementById(id);
const E = PG.esc;
let data = { rows: [], categories: [], tlds: [] }, cat = "", sel = null, suffix = "";
const riskColor = (n) => (n >= 8 ? "#e0524f" : n >= 6 ? "#f0903a" : n >= 3 ? "#d9a21f" : "#4a9fe0");
const actionTag = (a) => `<span class="tag ${a === "Blocked" ? "sev-Critical" : a === "Safe" ? "v-Safe" : "sev-Medium"}">${a}</span>`;

function filtered() {
  const q = $("q").value.trim().toLowerCase(), t = $("tld").value, a = $("action").value, i = $("impact").value;
  return data.rows.filter((r) => (!cat || r.category === cat) && (!t || r.tld === t) && (!a || r.action === a) && (!i || r.impact === i) && (!q || r.domain.includes(q)));
}

function render() {
  const total = data.rows.length;
  $("cats").innerHTML = `<button class="cat${cat ? "" : " on"}" data-c=""><span>All flagged domains</span><b>${total}</b><small>${data.rows.filter((r) => r.action === "Open").length} Active</small></button>` +
    data.categories.map((c) => `<button class="cat${cat === c.name ? " on" : ""}" data-c="${E(c.name)}"><span>${E(c.name)}</span><b>${c.total}</b><small>${c.active} Active</small></button>`).join("");
  const keep = $("tld").value;
  $("tld").innerHTML = `<option value="">TLD: all</option>` + data.tlds.map((t) => `<option${t === keep ? " selected" : ""}>${E(t)}</option>`).join("");
  const rows = filtered();
  $("rows").innerHTML = rows.length ? rows.map((r) => `<tr data-d="${E(r.domain)}" class="${sel === r.domain ? "sel" : ""}"><td><span class="score" style="background:${riskColor(r.risk)}">${r.risk}</span></td>
    <td><div class="clip" title="${E(r.domain)}">${E(r.domain)}</div><span class="sm-id">${r.brand ? "similar to " + E(r.brand) : E(r.category)}</span></td><td>${PG.sevTag(r.impact)}</td><td>${E(r.first.slice(5, 10))}</td><td>${E(r.last.slice(5, 10))}</td><td>${actionTag(r.action)}</td></tr>`).join("")
    : `<tr><td colspan="6" class="empty">${total ? "Nothing matches these filters." : "No flagged domains yet. Scan messages with links to see them here."}</td></tr>`;
  const r = data.rows.find((x) => x.domain === sel);
  $("detail").innerHTML = r ? `<div class="toolbar"><span class="score" style="background:${riskColor(r.risk)};width:46px;height:46px;font-size:20px">${r.risk}</span><span class="muted">Risk score</span></div>
    <dl><dt>Domain</dt><dd>${E(r.domain)}</dd><dt>Impersonated site</dt><dd>${r.legit ? E(r.legit) : "&mdash;"}</dd><dt>Signature</dt><dd>${E(r.signature || "&mdash;")}</dd><dt>Category</dt><dd>${E(r.category)}</dd>
    <dt>Signals</dt><dd>${r.signals.map((s) => `<span class="chip">${E(s)}</span>`).join("") || "&mdash;"}</dd><dt>First seen</dt><dd>${E(r.first)}</dd><dt>Last seen</dt><dd>${E(r.last)}</dd>
    <dt>Seen in</dt><dd>${r.scans} scan(s), highest score ${r.maxScore}</dd><dt>Attribution / insights</dt><dd style="color:var(--text)">${E(r.insight)}</dd></dl>
    <div class="toolbar" style="margin-top:14px"><button class="btn red sm" data-do="block">Block</button><button class="btn sm" data-do="safe">Mark as safe</button></div>` : `<div class="empty">Select a domain to see details.</div>`;
}

async function loadBlocklist() {
  const b = await PG.api("/api/blocklist?suffix=" + encodeURIComponent(suffix));
  $("bmeta").textContent = b.size + " blocked";
  $("tlds").innerHTML = `<button class="pill${suffix ? "" : " on"}" data-s="">All</button>` + Object.entries(b.tlds).map(([t, n]) => `<button class="pill${suffix === t ? " on" : ""}" data-s="${E(t)}">.${E(t)} ${n}</button>`).join("");
  $("blist").innerHTML = b.entries.length ? b.entries.map((e) => `<tr style="cursor:default"><td>${E(e.domain)}<span class="sm-id">${e.auto ? E(e.reason) : "added manually"}</span></td><td class="num"><button class="btn sm" data-un="${E(e.domain)}">Unblock</button></td></tr>`).join("") : `<tr><td class="empty">Nothing blocked here.</td></tr>`;
  $("safe").innerHTML = b.safe.length ? b.safe.map((d) => `<span class="chip">${E(d)} <button class="btn sm" data-unsafe="${E(d)}" aria-label="Remove ${E(d)} from allowlist">x</button></span>`).join("") : `<span class="muted">No domains marked safe.</span>`;
}

async function load() { data = await PG.api("/api/domains"); render(); loadBlocklist(); }
async function act(fn, msg) { try { await fn(); PG.toast(msg); await load(); } catch (e) { PG.toast(e.message); } }

$("cats").addEventListener("click", (e) => { const b = e.target.closest("[data-c]"); if (b) { cat = b.dataset.c; render(); } });
$("rows").addEventListener("click", (e) => { const tr = e.target.closest("tr[data-d]"); if (tr) { sel = tr.dataset.d; render(); } });
["q", "tld", "action", "impact"].forEach((id) => $(id).addEventListener("input", render));
$("detail").addEventListener("click", (e) => {
  const d = e.target.closest("[data-do]"); if (!d || !sel) return;
  act(() => PG.api(d.dataset.do === "block" ? "/api/blocklist" : "/api/domains/safe", { method: "POST", body: sel }), d.dataset.do === "block" ? "Blocked " + sel : "Marked safe");
});
$("blockBtn").addEventListener("click", () => act(() => PG.api("/api/blocklist", { method: "POST", body: $("newdom").value }).then(() => ($("newdom").value = "")), "Domain blocked"));
$("tlds").addEventListener("click", (e) => { const b = e.target.closest("[data-s]"); if (b) { suffix = b.dataset.s; loadBlocklist(); } });
$("blist").addEventListener("click", (e) => { const b = e.target.closest("[data-un]"); if (b) act(() => PG.api("/api/blocklist?domain=" + encodeURIComponent(b.dataset.un), { method: "DELETE" }), "Unblocked"); });
$("safe").addEventListener("click", (e) => { const b = e.target.closest("[data-unsafe]"); if (b) act(() => PG.api("/api/domains/safe?domain=" + encodeURIComponent(b.dataset.unsafe), { method: "DELETE" }), "Removed from allowlist"); });
$("checkBtn").addEventListener("click", async () => {
  try {
    const r = await PG.api("/api/blocklist/check?host=" + encodeURIComponent($("host").value));
    const nodes = r.labels.map((l, i) => `<span class="n${i < r.path.length ? " hit" : ""}">${E(l)}</span>`).join("<i>&rarr;</i>");
    $("lookup").innerHTML = `<div class="trie">${nodes}</div>` + (r.blocked ? `<span class="tag sev-Critical">BLOCKED</span> by rule <b>${E(r.rule)}</b>` : r.safe ? `<span class="tag v-Safe">ALLOWLISTED</span>` : `<span class="tag v-Safe">NOT BLOCKED</span>`) +
      `<p class="muted" style="margin:8px 0 0">Walked ${r.path.length} of ${r.labels.length} labels before the answer was known.</p>`;
  } catch (e) { PG.toast(e.message); }
});
$("export").addEventListener("click", () => PG.download("phishguard-domains.csv", ["domain,risk,impact,category,signature,first_seen,last_seen,scans,action",
  ...filtered().map((r) => [r.domain, r.risk, r.impact, r.category, r.signature, r.first, r.last, r.scans, r.action].map(PG.csvCell).join(","))].join("\n")));
PG.poll(load, 12000);
