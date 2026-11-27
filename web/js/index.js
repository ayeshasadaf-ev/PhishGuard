PG.shell("index.html");
async function load() {
  const [s, h] = await Promise.all([PG.api("/api/stats"), PG.api("/api/health")]);
  const k = s.kpis;
  document.getElementById("stats").innerHTML =
    [[k.total, "Scans"], [k.threats, "Threats"], [h.engine.rules, "Rules"], [h.blocklist.size, "Blocked"]]
      .map(([v, l]) => `<div><b>${v}</b><span>${l}</span></div>`).join("");
  const days = s.trend;
  document.getElementById("preview").innerHTML = PG.panelHead("Live preview", "last 7 days") +
    `<div class="mini"><div><b>${k.total}</b><span>Scans</span></div><div><b class="c-danger">${k.threats}</b><span>Threats</span></div><div><b>${k.avgScore}</b><span>Avg risk</span></div></div>` +
    (k.total ? Ch.lines(days.map((d) => d.label), [{ name: "Threats", color: Ch.COL.danger, values: days.map((d) => d.threats) }, { name: "Safe", color: Ch.COL.safe, values: days.map((d) => d.safe) }])
             : `<div class="empty">No scans yet.</div>`) +
    `<p style="margin:10px 0 0"><a class="btn" href="dashboard.html">View dashboard</a></p>`;
}
PG.poll(load, 15000);
