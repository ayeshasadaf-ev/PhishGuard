PG.shell("history.html");
const $ = (id) => document.getElementById(id);
const E = PG.esc, PAGE = 12;
let rows = [], verdict = "all", q = "", days = 0, sort = { k: "id", dir: -1 }, page = 0, shown = [];

const ICON = { Safe: ["&#10003;", "var(--safe)"], Suspicious: ["!", "var(--warn)"], "High Risk": ["&#10005;", "var(--danger)"] };

function filtered() {
  const now = Date.now();
  const out = rows.filter((r) => (verdict === "all" || r.verdict === verdict) &&
    (!days || now - PG.toDate(r.time).getTime() < days * 864e5) &&
    (!q || r.snippet.toLowerCase().includes(q) || String(r.id) === q.replace("#", "")));
  out.sort((a, b) => (a[sort.k] - b[sort.k]) * sort.dir);
  return out;
}

function render() {
  shown = filtered();
  const max = Math.max(0, Math.ceil(shown.length / PAGE) - 1);
  page = Math.min(page, max);
  const slice = shown.slice(page * PAGE, page * PAGE + PAGE);
  $("total").textContent = rows.length + " total scans";
  const cnt = (v) => (v === "all" ? rows.length : rows.filter((r) => r.verdict === v).length);
  $("pills").innerHTML = [["all", "All"], ["Safe", "Safe"], ["Suspicious", "Suspicious"], ["High Risk", "High risk"]]
    .map(([v, l]) => `<button class="pill${verdict === v ? " on" : ""}" data-v="${v}">${l} ${cnt(v)}</button>`).join("");
  $("rows").innerHTML = slice.length ? slice.map((r) => {
    const [g, c] = ICON[r.verdict] || ICON.Safe;
    const chips = r.tags.slice(0, 3).map((t) => `<span class="chip">${E(t)}</span>`).join("") + (r.tags.length > 3 ? `<span class="chip">+${r.tags.length - 3} more</span>` : "");
    return `<tr data-id="${r.id}"><td><span class="score" style="background:transparent;border:1px solid ${c};color:${c}" title="${E(r.verdict)}">${g}</span></td>
      <td><div class="clip">${E(r.snippet)}</div><span class="sm-id">#${r.id}</span></td><td title="${E(r.time)}">${E(PG.ago(r.time))}</td><td>${chips || '<span class="muted">none</span>'}</td>
      <td class="num"><span class="chip">${r.findings}</span></td><td class="num" style="color:${PG.scoreColor(r.score)};font-weight:700">${r.score}</td></tr>`;
  }).join("") : `<tr><td colspan="6" class="empty">${rows.length ? "Nothing matches these filters." : "No scans yet."}</td></tr>`;
  $("range").textContent = shown.length ? `${page * PAGE + 1}-${page * PAGE + slice.length} of ${shown.length}` : "0 results";
  $("prev").disabled = page === 0; $("next").disabled = page >= max;
  document.querySelectorAll("th.sort").forEach((th) => th.textContent = th.textContent.replace(/ [▲▼]$/, "") + (th.dataset.k === sort.k ? (sort.dir > 0 ? " ▲" : " ▼") : ""));
}

async function load() { rows = await PG.api("/api/history?limit=1000"); render(); }
$("rows").addEventListener("click", (e) => { const tr = e.target.closest("tr[data-id]"); if (tr) location.href = "scan.html?id=" + tr.dataset.id; });
$("pills").addEventListener("click", (e) => { const b = e.target.closest("[data-v]"); if (b) { verdict = b.dataset.v; page = 0; render(); } });
$("q").addEventListener("input", (e) => { q = e.target.value.trim().toLowerCase(); page = 0; render(); });
$("when").addEventListener("change", (e) => { days = +e.target.value; page = 0; render(); });
document.querySelectorAll("th.sort").forEach((th) => th.addEventListener("click", () => { sort = { k: th.dataset.k, dir: sort.k === th.dataset.k ? -sort.dir : -1 }; render(); }));
$("prev").addEventListener("click", () => { page--; render(); });
$("next").addEventListener("click", () => { page++; render(); });
$("export").addEventListener("click", () => PG.download("phishguard-history.csv",
  ["id,time,score,verdict,severity,findings,tags,text", ...shown.map((r) => [r.id, r.time, r.score, r.verdict, r.severity, r.findings, r.tags.join("; "), r.snippet].map(PG.csvCell).join(","))].join("\n")));
$("clear").addEventListener("click", async () => {
  if (!confirm("Delete all scan history and alerts? This cannot be undone.")) return;
  try { await PG.api("/api/history", { method: "DELETE" }); PG.toast("History cleared"); load(); } catch (e) { PG.toast(e.message); }
});
PG.poll(load, 15000);
