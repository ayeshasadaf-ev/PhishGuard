PG.shell("dashboard.html");
const $ = (id) => document.getElementById(id);
let trendRange = 7;

const kpi = (k, v, s, extra = "", cls = "") => `<div class="panel kpi ${cls}">${extra}<div class="k">${k}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;

function render(all, trendData, h) {
  const k = all.kpis, v = all.verdicts;
  $("chips").innerHTML = ["Live", h.engine.rules + " rules", h.blocklist.size + " blocked"].map((t) => `<span>${PG.esc(t)}</span>`).join("");
  const d = k.threatsDelta;
  $("kpis").innerHTML =
    kpi("Total scans", k.total, k.scansToday + " today") +
    kpi("Threats detected", k.threats, k.threatsToday + " today", d == null ? "" : `<span class="d" style="color:${d > 0 ? "var(--danger)" : "var(--safe)"}">${d > 0 ? "&#9650;" : "&#9660;"} ${Math.abs(d)}%</span>`) +
    kpi("Safe emails", v.safe, k.cleanRate + "% clean rate");
  $("kpis2").innerHTML =
    kpi("Critical", k.critical, "85+", "", "sm") + kpi("Open alerts", k.openAlerts, "to review", "", "sm") +
    kpi("Avg risk", k.avgScore, "out of 100", "", "sm") + kpi("Blocked domains", k.blocked, "total", "", "sm") +
    kpi("Cache hit rate", h.cache.hitRate + "%", h.cache.size + " / " + h.cache.capacity + " cached", "", "sm");

  const level = k.avgScore >= 60 ? ["HIGH", 3, "var(--danger)", "#e0524f"] : k.avgScore >= 30 ? ["MEDIUM", 2, "var(--warn)", "#e8a23a"] : ["LOW", 1, "var(--safe)", "#4fc48f"];
  $("gauge").innerHTML = PG.panelHead("Risk gauge") + `<div style="max-width:300px;margin:0 auto">${Ch.gauge(k.avgScore, level[3])}</div>` +
    `<div class="risk-bar">&bull; Avg risk score</div><div class="risk-bar">${[1, 2, 3].map((i) => `<i style="${i <= level[1] ? "background:" + level[2] : ""}"></i>`).join("")}<span style="color:${level[2]}">${level[0]} risk</span></div>`;

  const segs = [{ label: "Safe", value: v.safe, color: Ch.COL.safe }, { label: "Suspicious", value: v.suspicious, color: Ch.COL.warn }, { label: "Dangerous", value: v.dangerous, color: Ch.COL.danger }];
  $("verdicts").innerHTML = PG.panelHead("Verdict distribution") + `<div style="max-width:260px;margin:0 auto">${Ch.donut(segs, { center: [k.total, "TOTAL"] })}</div>` + Ch.legend(segs);

  $("trend").innerHTML = trendData.trend.some((t) => t.safe + t.threats) ?
    Ch.lines(trendData.trend.map((t) => t.label), [
      { name: "Dangerous", color: Ch.COL.danger, values: trendData.trend.map((t) => t.dangerous) },
      { name: "Suspicious", color: Ch.COL.warn, values: trendData.trend.map((t) => t.suspicious) },
      { name: "Safe", color: Ch.COL.safe, values: trendData.trend.map((t) => t.safe) }], { W: 1150 }) +
    `<div class="legend" style="grid-auto-flow:column;justify-content:start;gap:18px"><div><i style="background:${Ch.COL.danger}"></i>Dangerous</div><div><i style="background:${Ch.COL.warn}"></i>Suspicious</div><div><i style="background:${Ch.COL.safe}"></i>Safe</div></div>`
    : `<div class="empty">No scans in this period.</div>`;

  $("vectors").innerHTML = Ch.bars(all.categories.slice(0, 7));
  const ds = all.domains.map((x, i) => ({ label: x.name, value: x.count, color: Ch.PALETTE[i % Ch.PALETTE.length] }));
  $("domains").innerHTML = ds.length ? `<div style="max-width:200px;margin:0 auto">${Ch.donut(ds, { center: [ds.reduce((a, b) => a + b.value, 0), "HITS"] })}</div>${Ch.legend(ds)}` : `<div class="empty">No risky domains yet</div>`;
  $("origins").innerHTML = Ch.hbars(all.origins.map((o) => ({ name: o.name, count: o.count })));

  const rows = [["Rules", h.engine.rules + " active", "detection"], ["Blocklist", h.blocklist.size + " domains", "blocked"],
    ["Alert queue", h.heap.pending + " pending", "to triage"], ["Cache", h.cache.hits + " hits / " + h.cache.misses + " misses", "speed"]];
  $("health").innerHTML = rows.map(([n, m, s]) => `<div><span class="dot"></span><span>${PG.esc(n)}<small>${PG.esc(s)}</small></span><em>${PG.esc(m)}</em></div>`).join("");
  $("notes").innerHTML = all.insights.map((t) => `<p class="note">${PG.esc(t)}</p>`).join("");
}

async function load() {
  const [all, trend, h] = await Promise.all([PG.api("/api/stats"), PG.api("/api/stats?range=" + trendRange), PG.api("/api/health")]);
  render(all, trend, h);
}
document.querySelectorAll("#range button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("#range button").forEach((x) => x.classList.remove("on"));
  b.classList.add("on"); trendRange = +b.dataset.r; load();
}));
PG.poll(load);
