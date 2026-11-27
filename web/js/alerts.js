PG.shell("alerts.html");
const $ = (id) => document.getElementById(id);
const E = PG.esc, SEV = { Critical: "#ff4d4d", High: "#f0903a", Medium: "#e8c13a", Low: "#4a9fe0" };
const STATUS = ["New", "Investigating", "Resolved", "False positive"];
const ICON = { Critical: "&#9679;", High: "&#9650;", Medium: "&#9670;", Low: "&#9660;" };
let data = null, busy = false;

function render() {
  const f = $("fstatus").value;
  const list = data.alerts.filter((a) => !f || a.status === f);
  $("sev").innerHTML = Object.entries(data.bySeverity).reverse().map(([k, v]) => `<span class="tag sev-${k}">${k} ${v}</span>`).join("") + `<span class="muted" style="align-self:center">open alerts (New + Investigating)</span>`;
  $("count").textContent = list.length + " of " + data.total;
  $("rows").innerHTML = list.length ? list.map((a) => `<tr data-id="${a.id}"><td><span style="color:${SEV[a.severity]}">${ICON[a.severity]}</span> <span style="color:${SEV[a.severity]}">${a.severity}</span></td>
    <td>${E(a.time)}</td><td>${E(a.source)}<span class="sm-id">#${a.id} &middot; score ${a.score}</span></td><td>${E(a.event)}</td>
    <td><select data-st="${a.id}" class="st-${a.status.split(" ")[0]}" aria-label="Status of alert ${a.id}">${STATUS.map((s) => `<option${s === a.status ? " selected" : ""}>${s}</option>`).join("")}</select></td></tr>`).join("")
    : `<tr><td colspan="5" class="empty">No alerts yet.</td></tr>`;
  const h = data.heap;
  $("log").innerHTML = h.log.length ? h.log.map((l) => `<div style="display:block;border:0;padding:2px 0"><span class="muted">&gt;</span> ${E(l)}</div>`).join("") : `<div class="empty">No operations yet</div>`;
}

async function load() { if (busy) return; data = await PG.api("/api/alerts"); render(); }
$("fstatus").addEventListener("change", render);
$("next").addEventListener("click", async () => {
  try {
    const r = await PG.api("/api/alerts/next", { method: "POST", body: "" });
    PG.toast(r.triaged ? `Investigating #${r.triaged.id} (${r.triaged.severity}, ${r.triaged.score})` : "Queue is empty");
    load();
  } catch (e) { PG.toast(e.message); }
});
$("rows").addEventListener("change", async (e) => {
  const sel = e.target.closest("[data-st]"); if (!sel) return;
  busy = true;
  try { await PG.api(`/api/alerts/${sel.dataset.st}/status`, { method: "POST", body: sel.value }); } catch (er) { PG.toast(er.message); }
  busy = false; load();
});
$("rows").addEventListener("click", (e) => { const tr = e.target.closest("tr[data-id]"); if (tr && !e.target.closest("select")) location.href = "scan.html?id=" + tr.dataset.id; });
PG.poll(load, 8000);
