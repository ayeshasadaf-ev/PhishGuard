PG.shell("scan.html");
const $ = (id) => document.getElementById(id);
const E = PG.esc;
const SAMPLES = {
  phish: "Dear Customer,\n\nURGENT: We detected unauthorized activity on your account. Your account will be suspended within 24 hours unless you verify your account and confirm your identity.\n\nClick here to login: http://paypal-secure-verify.xyz/login?id=8842\n\nPlease enter your password and card number.\n\nSecurity Team",
  sms: "HBL ALERT!!! Your account is blocked. Verify now: http://192.168.44.12/hbl-login or share your OTP and CNIC to restore access!",
  sender: "From: PayPal Support <support@paypai-security.com>\nSubject: Verify your password\n\nYour account limitation begins within 24 hours. Verify now: https://paypai-security.com/login/verify\nReset your password immediately.",
  safe: "Hi Sara, are we still meeting tomorrow at 3pm to go over the project slides? I've shared the draft at https://docs.google.com/document/d/abc123. Thanks!"
};
const PH = { message: "Paste the email or SMS here...", url: "Paste a link, e.g. http://secure-hbl-login.xyz/verify" };
const SEV = { Critical: "#ff4d4d", High: "#f0903a", Medium: "#e8c13a", Low: "#4a9fe0" };
let mode = "message";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

document.querySelectorAll("#mode button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("#mode button").forEach((x) => x.classList.remove("on"));
  b.classList.add("on"); mode = b.dataset.m; $("input").placeholder = PH[mode]; $("input").rows = mode === "url" ? 3 : 7; $("input").focus();
}));
const counter = () => ($("counter").textContent = $("input").value.length.toLocaleString() + " / 20,000");
$("input").addEventListener("input", counter);
$("input").addEventListener("keydown", (e) => { if (e.ctrlKey && e.key === "Enter") scan(); });
document.querySelectorAll("[data-sample]").forEach((b) => b.addEventListener("click", () => { $("input").value = SAMPLES[b.dataset.sample]; counter(); $("input").focus(); }));
$("clearBtn").addEventListener("click", () => { $("input").value = ""; counter(); $("report").hidden = true; $("error").hidden = true; });
$("scanBtn").addEventListener("click", scan);

async function scan() {
  const text = $("input").value.trim();
  $("error").hidden = true;
  if (!text) { $("error").textContent = "Paste something to scan first."; $("error").hidden = false; return; }
  const btn = $("scanBtn"); btn.disabled = true; btn.textContent = "Scanning...";
  const steps = [...document.querySelectorAll("#progress .steps span")];
  $("progress").hidden = false; steps.forEach((s) => (s.className = ""));
  try {
    const req = PG.api("/api/scan", { method: "POST", body: text });
    req.catch(() => {});
    for (let i = 0; i < steps.length; i++) { steps[i].className = "on"; await sleep(260); steps[i].className = "done"; }
    const d = await req;
    show(d, text);
  } catch (e) { $("error").textContent = e.message === "Failed to fetch" ? "Could not scan. Try again." : e.message; $("error").hidden = false; }
  $("progress").hidden = true; btn.disabled = false; btn.textContent = "Scan now";
}

function highlight(text, findings) {
  const terms = new Map();
  findings.forEach((f) => f.terms.forEach((t) => t && !terms.has(t.toLowerCase()) && terms.set(t.toLowerCase(), /^(https?:|www\.)|@/i.test(t) ? "mark-url" : "mark-kw")));
  const box = document.createElement("div"); box.className = "marked";
  if (!terms.size) { box.textContent = text; return box; }
  const re = new RegExp([...terms.keys()].sort((a, b) => b.length - a.length).map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "gi");
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) box.append(text.slice(last, m.index));
    const mk = document.createElement("mark"); mk.className = terms.get(m[0].toLowerCase()) || "mark-kw"; mk.textContent = m[0]; box.append(mk);
    last = m.index + m[0].length;
  }
  box.append(text.slice(last));
  return box;
}

function show(d, text, note) {
  const accent = d.verdict === "Safe" ? "#4fc48f" : SEV[d.severity];
  const level = d.verdict === "Safe" ? "LOW" : d.severity.toUpperCase();
  const lvlColor = (l) => ({ CRITICAL: SEV.Critical, HIGH: SEV.High, MEDIUM: SEV.Medium, LOW: SEV.Low, CLEAR: "#3a5a8a" }[l]);
  const verdictNote = d.verdict === "High Risk" ? "Looks like phishing." : d.verdict === "Suspicious" ? "Some warning signs." : "Looks safe.";
  const root = $("report");
  root.innerHTML = `
    <div class="title" style="margin-bottom:12px"><div><h2 style="margin:0;font-size:18px;color:var(--mint2);font-weight:600">Result</h2>
      <div class="muted">${note ? E(note) : "What we found"}</div></div><span class="grow"></span>
      <button class="btn" id="again">New scan</button></div>
    <div class="scan-grid"><div class="stack" style="display:grid;gap:16px">
      <div class="panel riskcard" style="--accent:${accent};border-left-color:${accent}">
        <div><div class="k">Risk level</div><div class="big">${level}</div></div>
        <div><div class="k">Score</div><div class="big" style="color:var(--mint2)">${d.score}<small>/100</small></div></div>
        <div><div class="k">Verdict</div><div>${E(verdictNote)}</div></div></div>
      <div class="panel">${PG.panelHead("Findings", d.findings.length)}<div id="finds"></div></div>
      <div class="panel">${PG.panelHead("Links", d.links.length)}<div class="tscroll" id="links"></div></div>
      <div class="panel">${PG.panelHead("Highlights")}<div id="marked"></div>
        <p class="muted" style="margin:8px 0 0"><mark class="mark-kw">wording</mark> <mark class="mark-url">link or sender</mark></p></div>
    </div><div style="display:grid;gap:16px">
      <div class="panel">${PG.panelHead("Breakdown")}${d.breakdown.map((b) => `<div class="bd"><div><span>${E(b.name)}</span><span>${b.percent}%</span></div><small style="color:${lvlColor(b.level)}">${b.level}</small><div class="t"><i style="width:${b.percent}%;background:${lvlColor(b.level)}"></i></div></div>`).join("")}</div>
      <div class="panel">${PG.panelHead("Summary")}<p class="note" style="margin:0">${E(d.narrative)}</p><p class="muted" style="margin:10px 0 0;font-size:12px">${E(new Date().toLocaleString())}</p></div>
      <div class="panel todo">${PG.panelHead("What to do")}${d.tips.map((t) => `<label><input type="checkbox"><span>${E(t)}</span></label>`).join("")}</div>
    </div></div>`;
  $("finds").innerHTML = d.findings.length ? d.findings.map((f) => `<div class="finding"><span>${PG.sevTag(f.severity)}</span><b>${E(f.title)}</b><span class="chip">${E(f.evidence)}</span><p>${E(f.detail)}</p></div>`).join("") : `<div class="empty">Nothing suspicious found.</div>`;
  $("links").innerHTML = d.links.length ? `<table class="tbl"><thead><tr><th>URL</th><th>Host</th><th>Risk</th><th>Reason</th><th></th></tr></thead><tbody>${d.links.map((l, i) =>
    `<tr style="cursor:default"><td class="clip" title="${E(l.url)}">${E(l.url)}</td><td>${E(l.host)}</td><td><span class="tag ${l.risk === "DANGEROUS" ? "sev-Critical" : l.risk === "SUSPICIOUS" ? "sev-Medium" : "v-Safe"}">${l.risk}</span></td><td>${E(l.reason)}</td><td><button class="btn sm red" data-block="${i}">Block</button></td></tr>`).join("")}</tbody></table>` : `<div class="empty">No links in this message.</div>`;
  $("marked").append(highlight(text, d.findings));
  $("again").addEventListener("click", () => { root.hidden = true; $("form").hidden = false; $("input").focus(); scrollTo({ top: 0, behavior: "smooth" }); });
  root.querySelectorAll("[data-block]").forEach((b) => b.addEventListener("click", async () => {
    try { await PG.api("/api/blocklist", { method: "POST", body: d.links[+b.dataset.block].host }); PG.toast("Blocked " + d.links[+b.dataset.block].host); b.disabled = true; }
    catch (e) { PG.toast(e.message); }
  }));
  root.hidden = false; $("form").hidden = true;
  root.scrollIntoView({ behavior: "smooth", block: "start" });
}

// open a stored scan: scan.html?id=12
const id = new URLSearchParams(location.search).get("id");
if (id) PG.api("/api/scans/" + encodeURIComponent(id)).then(async (d) => {
  const rows = await PG.api("/api/history?limit=1000");
  const row = rows.find((r) => String(r.id) === id);
  show(d, row ? row.snippet : "", "Scan #" + id);
}).catch((e) => { $("error").textContent = e.message; $("error").hidden = false; });
