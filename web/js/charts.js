/* Hand-made SVG charts. Every function returns a string; all labels are escaped. */
const Ch = (() => {
  const e = PG.esc;
  const COL = { safe: "#4fc48f", warn: "#e8a23a", danger: "#e0524f", Critical: "#ff4d4d", High: "#f0903a", Medium: "#e8c13a", Low: "#4a9fe0",
                mint: "#60a5fa", violet: "#8b7cf0", teal: "#2bb3c0", pink: "#e05a9c" };
  const PALETTE = [COL.mint, COL.Low, COL.warn, COL.violet, COL.danger, COL.teal, COL.pink, COL.High];
  const rad = (d) => (d * Math.PI) / 180;
  const pt = (cx, cy, r, deg) => [cx + r * Math.cos(rad(deg)), cy + r * Math.sin(rad(deg))];
  function arc(cx, cy, r, a0, a1) {
    const [x0, y0] = pt(cx, cy, r, a0), [x1, y1] = pt(cx, cy, r, a1);
    return `M${x0.toFixed(2)} ${y0.toFixed(2)} A${r} ${r} 0 ${a1 - a0 > 180 ? 1 : 0} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`;
  }

  function donut(segs, { center = ["", ""], thick = 22 } = {}) {
    const R = 80, C = 2 * Math.PI * R, total = segs.reduce((a, s) => a + s.value, 0);
    let off = 0, out = `<svg class="ch" viewBox="0 0 220 220" role="img" aria-label="Donut chart"><g transform="rotate(-90 110 110)">
      <circle cx="110" cy="110" r="${R}" fill="none" stroke="#16294a" stroke-width="${thick}"/>`;
    if (total > 0) for (const s of segs) {
      if (!s.value) continue;
      const len = (s.value / total) * C;
      out += `<circle cx="110" cy="110" r="${R}" fill="none" stroke="${s.color}" stroke-width="${thick}" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-off}"><title>${e(s.label)}: ${s.value}</title></circle>`;
      off += len;
    }
    return out + `</g><text class="big" x="110" y="116" text-anchor="middle">${e(center[0])}</text><text x="110" y="136" text-anchor="middle">${e(center[1])}</text></svg>`;
  }

  const legend = (segs) => `<div class="legend">${segs.map((s) => `<div><i style="background:${s.color}"></i>${e(s.label)}<b>${s.value}</b></div>`).join("")}</div>`;

  function gauge(value, color) {
    const cx = 110, cy = 110, r = 82, a0 = 135, a1 = 405, v = a0 + (a1 - a0) * Math.min(100, value) / 100;
    const [sx, sy] = pt(cx, cy, r, v);
    return `<svg class="ch" viewBox="0 0 220 200" role="img" aria-label="Risk gauge ${value} of 100">
      <path d="${arc(cx, cy, r, a0, a1)}" fill="none" stroke="#16294a" stroke-width="12" stroke-linecap="round"/>
      ${value > 0 ? `<path d="${arc(cx, cy, r, a0, v)}" fill="none" stroke="${color}" stroke-width="12" stroke-linecap="round" style="filter:drop-shadow(0 0 6px ${color})"/>` : ""}
      <circle cx="${sx}" cy="${sy}" r="6" fill="${color}"/>
      <text x="110" y="122" text-anchor="middle" style="font-size:46px;fill:${color}">${value}</text><text x="110" y="144" text-anchor="middle">/ 100</text></svg>`;
  }

  /** Vertical bars. items: [{name, count}] */
  function bars(items, { color = COL.mint } = {}) {
    if (!items.length) return `<div class="empty">No data yet</div>`;
    const W = 420, H = 220, pad = 28, max = Math.max(1, ...items.map((i) => i.count)), bw = (W - pad) / items.length;
    let s = `<svg class="ch" viewBox="0 0 ${W} ${H}" role="img" aria-label="Bar chart">`;
    for (let g = 0; g <= 4; g++) { const y = 14 + (H - 62) * (1 - g / 4); s += `<line x1="${pad}" x2="${W}" y1="${y}" y2="${y}" stroke="#16294a"/><text x="${pad - 6}" y="${y + 3}" text-anchor="end">${Math.round(max * g / 4)}</text>`; }
    items.forEach((it, i) => {
      const h = (H - 62) * it.count / max, x = pad + i * bw + bw * 0.2, y = 14 + (H - 62) - h;
      const lab = it.name.length > 11 ? it.name.slice(0, 10) + "…" : it.name;
      s += `<rect x="${x}" y="${y}" width="${bw * 0.6}" height="${h}" fill="${color}" opacity=".85"><title>${e(it.name)}: ${it.count}</title></rect>
            <text x="${x + bw * 0.3}" y="${H - 38}" text-anchor="end" transform="rotate(-35 ${x + bw * 0.3} ${H - 38})">${e(lab)}</text>`;
    });
    return s + "</svg>";
  }

  /** Horizontal bars as HTML. */
  function hbars(items, fmt = (n) => n) {
    if (!items.length) return `<div class="empty">No data yet</div>`;
    const max = Math.max(1, ...items.map((i) => i.count));
    return items.map((i) => `<div class="hb"><span class="l" title="${e(i.name)}">${e(i.name)}</span><span class="t"><i style="width:${Math.max(4, 100 * i.count / max)}%"></i></span><b>${fmt(i.count)}</b></div>`).join("");
  }

  /** Multi-series line/area chart. series: [{name, color, values[]}] */
  function lines(labels, series, { area = true, W = 640 } = {}) {
    const H = 240, L = 34, B = 26, T = 10, n = labels.length;
    const max = Math.max(4, ...series.flatMap((s) => s.values));
    const x = (i) => L + (n <= 1 ? 0 : ((W - L - 8) * i) / (n - 1)), y = (v) => T + (H - T - B) * (1 - v / max);
    let s = `<svg class="ch" viewBox="0 0 ${W} ${H}" role="img" aria-label="Trend chart"><defs>`;
    series.forEach((se, k) => (s += `<linearGradient id="lg${k}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${se.color}" stop-opacity=".35"/><stop offset="1" stop-color="${se.color}" stop-opacity="0"/></linearGradient>`));
    s += "</defs>";
    for (let g = 0; g <= 4; g++) { const v = (max * g) / 4, yy = y(v); s += `<line x1="${L}" x2="${W - 8}" y1="${yy}" y2="${yy}" stroke="#16294a"/><text x="${L - 6}" y="${yy + 3}" text-anchor="end">${Math.round(v)}</text>`; }
    const step = Math.ceil(n / 8);
    labels.forEach((l, i) => { if (i % step === 0 || i === n - 1) s += `<text x="${x(i)}" y="${H - 8}" text-anchor="middle">${e(l)}</text>`; });
    series.forEach((se, k) => {
      const d = se.values.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join(" ");
      if (area) s += `<path d="${d} L${x(n - 1)} ${y(0)} L${x(0)} ${y(0)} Z" fill="url(#lg${k})"/>`;
      s += `<path d="${d}" fill="none" stroke="${se.color}" stroke-width="2"/>`;
    });
    labels.forEach((l, i) => {
      const tip = l + ": " + series.map((se) => se.name + " " + se.values[i]).join(", ");
      s += `<rect x="${x(i) - (W - L) / n / 2}" y="${T}" width="${(W - L) / n}" height="${H - T - B}" fill="transparent"><title>${e(tip)}</title></rect>`;
    });
    return s + "</svg>";
  }

  /** Radar with one axis per item (values 0-100). */
  function radar(axes) {
    const cx = 130, cy = 120, R = 78, n = axes.length;
    const p = (i, r) => pt(cx, cy, r, -90 + (360 / n) * i).map((v) => v.toFixed(1)).join(",");
    let s = `<svg class="ch" viewBox="0 0 260 250" role="img" aria-label="Severity radar">`;
    for (const f of [0.25, 0.5, 0.75, 1]) s += `<polygon points="${axes.map((_, i) => p(i, R * f)).join(" ")}" fill="none" stroke="#16294a"/>`;
    axes.forEach((a, i) => {
      const [lx, ly] = pt(cx, cy, R + 22, -90 + (360 / n) * i);
      s += `<line x1="${cx}" y1="${cy}" x2="${p(i, R).split(",")[0]}" y2="${p(i, R).split(",")[1]}" stroke="#16294a"/>
            <text x="${lx}" y="${ly - 2}" text-anchor="middle" class="mid" style="font-size:12px">${a.value}%</text><text x="${lx}" y="${ly + 11}" text-anchor="middle">${e(a.label)}</text>`;
    });
    s += `<polygon points="${axes.map((a, i) => p(i, (R * Math.max(2, a.value)) / 100)).join(" ")}" fill="rgba(240,144,58,.25)" stroke="#f0903a" stroke-width="2"/>`;
    axes.forEach((a, i) => { const [px, py] = p(i, (R * Math.max(2, a.value)) / 100).split(","); s += `<circle cx="${px}" cy="${py}" r="4" fill="${a.color}"/>`; });
    return s + "</svg>";
  }

  /** Concentric rings: critical (outer) to low (inner), each filled by its share of `total`. */
  function rings(it) {
    const rs = [["critical", COL.Critical, 54], ["high", COL.High, 44], ["medium", COL.Medium, 34], ["low", COL.Low, 24]];
    let s = `<svg class="ch" viewBox="0 0 130 130" role="img" aria-label="${e(it.status)} alerts by severity">`;
    for (const [k, c, r] of rs) {
      const f = it.total ? it[k] / it.total : 0;
      s += `<circle cx="65" cy="65" r="${r}" fill="none" stroke="#16294a" stroke-width="6"/>`;
      if (f > 0) s += `<path d="${arc(65, 65, r, -90, -90 + Math.min(359.9, 360 * f))}" fill="none" stroke="${c}" stroke-width="6" stroke-linecap="round"><title>${k}: ${it[k]}</title></path>`;
    }
    return s + `<text class="mid" x="65" y="70" text-anchor="middle" style="font-size:16px">${it.total}</text></svg>`;
  }

  // very rough continent outlines as [lon, lat] points
  const LAND = [
    [[-168,66],[-140,70],[-110,73],[-85,72],[-62,62],[-55,50],[-67,45],[-76,38],[-81,31],[-80,25],[-90,29],[-97,26],[-97,20],[-88,16],[-83,10],[-78,8],[-85,10],[-92,15],[-105,20],[-110,24],[-115,30],[-123,38],[-125,48],[-135,58],[-150,60],[-165,62]],
    [[-78,8],[-62,10],[-50,0],[-35,-6],[-40,-22],[-48,-28],[-58,-38],[-65,-45],[-70,-55],[-75,-48],[-72,-30],[-70,-18],[-81,-6],[-80,2]],
    [[-55,60],[-45,60],[-20,70],[-20,82],[-60,82],[-72,76]],
    [[-10,36],[-9,43],[-2,48],[2,51],[8,54],[10,58],[5,62],[15,69],[28,71],[40,67],[42,60],[35,52],[30,46],[28,41],[22,37],[12,38],[5,43],[-5,36]],
    [[-17,21],[-10,32],[-5,36],[10,37],[20,32],[32,31],[35,25],[43,12],[51,12],[40,-3],[40,-15],[35,-25],[20,-35],[15,-28],[12,-12],[9,-1],[9,4],[-8,4],[-17,14]],
    [[28,41],[35,37],[44,38],[50,38],[55,26],[60,22],[68,24],[72,20],[77,8],[80,15],[88,22],[92,20],[98,10],[104,1],[108,12],[121,22],[122,30],[120,38],[128,36],[130,43],[142,52],[160,60],[180,68],[170,70],[130,72],[100,78],[70,73],[60,68],[40,67],[42,60],[35,52],[30,46]],
    [[35,30],[34,28],[43,13],[52,16],[58,22],[56,26],[48,30]],
    [[114,-22],[122,-18],[130,-12],[137,-12],[142,-11],[146,-19],[153,-26],[150,-37],[141,-38],[135,-34],[130,-32],[115,-34]],
    [[-6,50],[1,51],[-2,58],[-6,57]], [[130,32],[141,36],[142,44],[140,40]]
  ];

  /** Threat map: arcs from each origin to the home location. origins: [{code,lat,lon,count}] */
  function worldMap(origins, home) {
    const W = 720, H = 300, X = (lo) => ((lo + 180) / 360) * W, Y = (la) => ((85 - la) / 145) * H;
    let s = `<svg class="ch" viewBox="0 0 ${W} ${H}" role="img" aria-label="Threat map (simulated locations)">`;
    for (let lo = -150; lo <= 180; lo += 30) s += `<line x1="${X(lo)}" x2="${X(lo)}" y1="0" y2="${H}" stroke="#12233f"/>`;
    for (let la = -60; la <= 80; la += 20) s += `<line y1="${Y(la)}" y2="${Y(la)}" x1="0" x2="${W}" stroke="#12233f"/>`;
    for (const poly of LAND) s += `<polygon points="${poly.map(([lo, la]) => X(lo).toFixed(1) + "," + Y(la).toFixed(1)).join(" ")}" fill="rgba(59,130,246,.13)" stroke="rgba(59,130,246,.45)" stroke-width="1"/>`;
    const hx = X(home.lon), hy = Y(home.lat);
    for (const o of origins) {
      if (o.code === home.code) continue;
      const ox = X(o.lon), oy = Y(o.lat), mx = (ox + hx) / 2, my = Math.min(oy, hy) - Math.hypot(ox - hx, oy - hy) * 0.3;
      s += `<path d="M${ox} ${oy} Q${mx} ${my} ${hx} ${hy}" fill="none" stroke="#e8a23a" stroke-width="1.4" stroke-dasharray="4 3" opacity=".85"/>
            <circle cx="${ox}" cy="${oy}" r="${3 + Math.min(5, o.count)}" fill="#e0524f"><title>${e(o.name)}: ${o.count}</title></circle><text x="${ox + 8}" y="${oy + 3}">${e(o.code)}</text>`;
    }
    return s + `<circle cx="${hx}" cy="${hy}" r="5" fill="#60a5fa"/><circle cx="${hx}" cy="${hy}" r="10" fill="none" stroke="#60a5fa"/><text x="${hx + 12}" y="${hy + 14}" style="fill:#60a5fa">${e(home.code)}</text></svg>`;
  }

  return { COL, PALETTE, donut, legend, gauge, bars, hbars, lines, radar, rings, worldMap };
})();
