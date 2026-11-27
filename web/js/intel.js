PG.shell("intel.html");
const $ = (id) => document.getElementById(id);
let range = 0;
const HOME = { code: "PK", name: "Pakistan", lat: 33.7, lon: 73.05 };
const count = (cats, ...names) => cats.filter((c) => names.includes(c.name)).reduce((a, c) => a + c.count, 0);
const kpi = (k, v, s, cls = "") => `<div class="panel kpi sm"><div class="k">${k}</div><div class="v ${cls}">${v}</div><div class="s">${s}</div></div>`;

async function load() {
  const s = await PG.api("/api/stats?range=" + range), k = s.kpis;
  $("kpis").innerHTML = kpi("Total threats", k.threats, "of " + k.total + " scans") + kpi("Critical", k.critical, "score 85+", "c-crit") +
    kpi("Credential theft", count(s.categories, "Credential Theft Request"), "password / OTP requests") +
    kpi("Brand impersonation", count(s.categories, "Brand Impersonation", "Typosquatting Domain"), "look-alike domains") + kpi("Blocked", k.blocked, "domains in blocklist");

  $("radar").innerHTML = Ch.radar(s.severity.map((x) => ({ label: x.name, value: x.percent, color: Ch.COL[x.name] })));
  const a = s.accuracy, segs = [{ label: "Confirmed threats", value: a.confirmed, color: Ch.COL.mint }, { label: "False positives", value: a.falsePositives, color: Ch.COL.warn },
    { label: "Blocked automatically", value: a.autoBlocked, color: Ch.COL.Low }, { label: "Pending review", value: a.pending, color: "#3a5a6e" }];
  $("acc").innerHTML = `<div style="max-width:230px;margin:0 auto">${Ch.donut(segs, { center: [k.threats, "THREATS"] })}</div>` + Ch.legend(segs);

  $("map").innerHTML = Ch.worldMap(s.origins, HOME);
  $("feed").innerHTML = s.feed.length ? s.feed.map((f) => `<div><span class="dot" style="background:${Ch.COL[f.severity]};color:${Ch.COL[f.severity]}"></span><span title="${PG.esc(f.source)}">${PG.esc(f.event)}</span><small>${f.source === "message" ? "local" : PG.esc(f.code) + " &rarr; PK"}</small><small>${PG.esc(f.time)}</small></div>`).join("") : `<div class="empty">No attacks in this period</div>`;
  $("brands").innerHTML = s.brands.length ? s.brands.map((b) => `<div class="brandrow"><span>${PG.esc(b.name)}</span><b>${b.count}</b></div>`).join("") : `<div class="empty">No impersonation yet</div>`;

  const t = s.trend;
  $("trend").innerHTML = Ch.lines(t.map((x) => x.label), [{ name: "Critical", color: Ch.COL.Critical, values: t.map((x) => x.critical) },
    { name: "High", color: Ch.COL.High, values: t.map((x) => x.high) }, { name: "Medium", color: Ch.COL.Medium, values: t.map((x) => x.medium) }], { area: false, W: 400 });
  $("types").innerHTML = Ch.hbars(s.categories.slice(0, 8));
  $("rings").innerHTML = s.pipeline.map((p) => `<div>${Ch.rings(p)}${PG.esc(p.status)}</div>`).join("");
}
document.querySelectorAll("#range button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("#range button").forEach((x) => x.classList.remove("on"));
  b.classList.add("on"); range = +b.dataset.r; load();
}));
PG.poll(load, 10000);
