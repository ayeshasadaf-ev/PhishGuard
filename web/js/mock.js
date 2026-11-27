/* Built-in demo backend. Used automatically when no PhishGuard server answers /api,
   so the site works from any static host or just by opening the files. Data lives in localStorage. */
const PGMock = (() => {
  const KEY = "pg_demo_v1", RULES = 12;
  const SEVR = { Low: 1, Medium: 2, High: 3, Critical: 4 };
  const BRANDS = ["paypal", "hbl", "amazon", "google", "microsoft", "apple", "netflix", "facebook", "meezan", "ubl", "easypaisa", "jazzcash"];
  const BAD_TLD = ["xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "zip", "work", "icu", "buzz"];
  const SHORT = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "is.gd"];
  const GEO = { xyz: ["Russia", "RU", 55.7, 37.6], top: ["China", "CN", 39.9, 116.4], click: ["Ukraine", "UA", 50.4, 30.5], tk: ["Netherlands", "NL", 52.4, 4.9],
    ml: ["Nigeria", "NG", 9.1, 7.4], icu: ["China", "CN", 39.9, 116.4], com: ["United States", "US", 38.9, -77], net: ["Germany", "DE", 52.5, 13.4],
    work: ["Brazil", "BR", -15.8, -47.9], zip: ["India", "IN", 28.6, 77.2], ip: ["Russia", "RU", 55.7, 37.6], none: ["Pakistan", "PK", 33.7, 73.05] };
  const HOME = GEO.none;

  let S = null, saved = true;
  const save = () => { try { localStorage.setItem(KEY, JSON.stringify(S)); } catch { /* storage blocked: stay in memory */ } };
  function state() {
    if (S) return S;
    try { S = JSON.parse(localStorage.getItem(KEY)); } catch { S = null; }
    if (!S) S = { next: 1, scans: [], blocked: {}, safe: [], log: [], hits: 0, misses: 0, seeded: false };
    if (!S.seeded) { S.seeded = true; seed(36); }
    return S;
  }
  const pad = (n) => String(n).padStart(2, "0");
  const fmt = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  const toD = (t) => new Date(String(t).replace(" ", "T"));
  const levelOf = (n) => (n >= 85 ? "Critical" : n >= 60 ? "High" : n >= 30 ? "Medium" : "Low");
  const verdictOf = (n) => (n >= 60 ? "High Risk" : n >= 30 ? "Suspicious" : "Safe");

  function lev(a, b) {
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    return d[a.length][b.length];
  }
  const hostOf = (u) => { try { return new URL(/^https?:/i.test(u) ? u : "http://" + u).hostname.toLowerCase(); } catch { return ""; } };
  const isIp = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
  const tldOf = (h) => (isIp(h) ? "ip" : h.split(".").pop());
  const legitFor = (h, b) => h === b + ".com" || h.endsWith("." + b + ".com") || (b === "google" && h.endsWith(".google.com"));
  /** brand check for one host: returns {brand, kind} or null */
  function brandHit(h) {
    if (isIp(h)) return null;
    for (const b of BRANDS) {
      if (legitFor(h, b)) return null;
      const labels = h.split(".").slice(0, -1).flatMap((l) => l.split("-"));
      if (labels.includes(b) || labels.some((l) => l.length > b.length + 1 && l.includes(b) && h.includes(b + "-"))) return { brand: b, kind: "Brand Impersonation" };
      if (labels.some((l) => l.length >= 4 && l !== b && lev(l, b) <= 1 + (b.length > 6 ? 1 : 0) && l[0] === b[0])) return { brand: b, kind: "Typosquatting Domain" };
    }
    return null;
  }
  function isBlocked(h) { const b = state().blocked; return Object.keys(b).find((d) => h === d || h.endsWith("." + d)) || null; }
  const isSafe = (h) => state().safe.some((d) => h === d || h.endsWith("." + d));

  function analyze(raw) {
    const text = raw.trim(), F = [], add = (severity, title, evidence, detail, terms, w, grp) => F.push({ severity, title, evidence, detail, terms: terms.filter(Boolean), w, grp });
    let urls = [...new Set(text.match(/(https?:\/\/[^\s<>"']+|www\.[^\s<>"']+)/gi) || [])].map((u) => u.replace(/[.,;)]+$/, ""));
    if (!urls.length && /^[^\s]+\.[a-z]{2,}(\/\S*)?$/i.test(text)) urls = [text];
    const links = urls.map((u) => {
      const host = hostOf(u), tld = tldOf(host), bh = brandHit(host);
      let risk = "SAFE", reason = "No warning signs";
      if (isBlocked(host)) { risk = "DANGEROUS"; reason = "On your blocklist"; }
      else if (isIp(host)) { risk = "DANGEROUS"; reason = "Raw IP address instead of a name"; }
      else if (bh) { risk = "DANGEROUS"; reason = bh.kind === "Typosquatting Domain" ? "Looks like " + bh.brand + " but is not" : "Uses the " + bh.brand + " name on a different site"; }
      else if (BAD_TLD.includes(tld)) { risk = "SUSPICIOUS"; reason = "Domain ending ." + tld + " is often abused"; }
      else if (SHORT.includes(host)) { risk = "SUSPICIOUS"; reason = "Shortened link hides the target"; }
      else if (/^http:/i.test(u) && /login|verify|secure|account/i.test(u)) { risk = "SUSPICIOUS"; reason = "Login page without HTTPS"; }
      return { url: u, host, risk, reason, brand: bh && bh.brand, kind: bh && bh.kind };
    });
    const hosts = links.map((l) => l.host);
    const m = (re) => [...new Set((text.match(re) || []).map((s) => s.trim()))];
    let t;
    if ((t = m(/urgent(ly)?|immediately|act now|within \d+ hours|expires?( soon)?|final notice|last warning/gi)).length) add("Medium", "Urgent language", t.slice(0, 3).join(", "), "Pushes you to act before thinking.", t, 12, "Wording");
    if ((t = m(/password|\botp\b|\bcnic\b|\bpin\b|card number|\bssn\b|verify your (account|identity)|confirm your identity|login details/gi)).length) add("High", "Credential Theft Request", t.slice(0, 3).join(", "), "Real companies never ask for these by message.", t, 24, "Credentials");
    if ((t = m(/(blocked|suspended|limited|locked|unauthori[sz]ed activity|limitation)/gi)).length) add("Medium", "Account threat", t.slice(0, 3).join(", "), "Claims something bad will happen to your account.", t, 12, "Wording");
    if ((t = m(/winner|prize|lottery|gift card|claim your|refund|you have won/gi)).length) add("Medium", "Prize or money lure", t.slice(0, 3).join(", "), "Offers money or rewards to get a click.", t, 12, "Wording");
    if (/dear (customer|user|client|account holder)/i.test(text)) add("Low", "Generic greeting", "Dear customer", "Real senders usually use your name.", m(/dear (customer|user|client|account holder)/gi), 6, "Wording");
    if (/!{2,}/.test(text) || (text.match(/\b[A-Z]{4,}\b/g) || []).length >= 3) add("Low", "Shouting style", "!!! / CAPS", "Pressure style common in scams.", m(/!{2,}/g), 6, "Wording");
    const bad = links.filter((l) => BAD_TLD.includes(tldOf(l.host)));
    if (bad.length) add("High", "Suspicious domain ending", bad.map((l) => l.host).slice(0, 2).join(", "), "These endings are cheap and often abused.", bad.map((l) => l.url), 20, "Links");
    const ip = links.filter((l) => isIp(l.host));
    if (ip.length) add("Critical", "IP address link", ip[0].host, "A raw IP address hides who owns the site.", ip.map((l) => l.url), 30, "Links");
    const sh = links.filter((l) => SHORT.includes(l.host));
    if (sh.length) add("Medium", "Link shortener", sh[0].host, "You cannot see where the link goes.", sh.map((l) => l.url), 10, "Links");
    const bi = links.filter((l) => l.kind === "Brand Impersonation"), ty = links.filter((l) => l.kind === "Typosquatting Domain");
    const from = text.match(/^from:\s*"?([^<\n"]*?)"?\s*<([^>\s]+)@([^>\s]+)>/im);
    let fromHit = null;
    if (from) {
      const dom = from[3].toLowerCase(), nameBrand = BRANDS.find((b) => from[1].toLowerCase().includes(b));
      fromHit = brandHit(dom);
      if (nameBrand && !legitFor(dom, nameBrand)) add("High", "Sender mismatch", from[1].trim() + " <" + from[2] + "@" + from[3] + ">", "Name says " + nameBrand + " but the address is from " + dom + ".", [from[0].replace(/^from:\s*/i, ""), dom], 22, "Sender");
    }
    const biT = bi.map((l) => l.url), tyT = ty.map((l) => l.url);
    if (fromHit && fromHit.kind === "Brand Impersonation") biT.push(from[3]);
    if (fromHit && fromHit.kind === "Typosquatting Domain") tyT.push(from[3]);
    if (biT.length) add("Critical", "Brand Impersonation", [...new Set(bi.map((l) => l.brand))].join(", ") || fromHit.brand, "Uses a well-known name on a site that is not theirs.", biT, 30, "Links");
    if (tyT.length) add("Critical", "Typosquatting Domain", ty.map((l) => l.host).concat(fromHit && fromHit.kind === "Typosquatting Domain" ? [from[3]] : [])[0], "One letter off from a real brand.", tyT, 30, "Links");
    const blk = links.filter((l) => isBlocked(l.host));
    if (blk.length) add("Critical", "Blocklisted domain", blk[0].host, "You blocked this domain earlier.", blk.map((l) => l.url), 30, "Links");

    const score = Math.min(100, F.reduce((a, f) => a + f.w, 0)), verdict = verdictOf(score), severity = levelOf(score);
    const grp = (g, max) => { const p = Math.min(100, Math.round((F.filter((f) => f.grp === g).reduce((a, f) => a + f.w, 0) / max) * 100)); return { name: g, percent: p, level: p >= 70 ? "CRITICAL" : p >= 45 ? "HIGH" : p >= 20 ? "MEDIUM" : p > 0 ? "LOW" : "CLEAR" }; };
    const sorted = F.slice().sort((a, b) => SEVR[b.severity] - SEVR[a.severity] || b.w - a.w);
    const narrative = verdict === "Safe" ? "Nothing in this message looks like a phishing attempt." :
      "Main signals: " + sorted.slice(0, 3).map((f) => f.title.toLowerCase()).join(", ") + ". " + (verdict === "High Risk" ? "Treat this as a phishing attempt." : "Check it before you act.");
    const tips = verdict === "Safe" ? ["Still avoid sharing passwords by message."] :
      ["Do not click any link", "Do not reply or share codes", "Report it and delete it", ...(links.length ? ["Block the domains below"] : [])];
    const brands = [...new Set(bi.concat(ty).map((l) => l.brand).concat(fromHit ? [fromHit.brand] : []))];
    return { score, verdict, severity, findings: sorted.map(({ w, grp: g, ...f }) => f), links, brands, narrative, tips,
      breakdown: [grp("Links", 60), grp("Credentials", 24), grp("Wording", 30), grp("Sender", 22)] };
  }

  /* ---------- max-heap (severity, then score, then newest) ---------- */
  const rank = (a) => SEVR[a.severity] * 1e6 + a.score * 1e3 + a.id;
  function heapOf(items, log) {
    const h = [];
    const up = (i) => { while (i > 0) { const p = (i - 1) >> 1; if (rank(h[p]) >= rank(h[i])) break; [h[p], h[i]] = [h[i], h[p]]; i = p; } };
    const down = (i) => { for (;;) { let m = i; const l = 2 * i + 1, r = l + 1; if (l < h.length && rank(h[l]) > rank(h[m])) m = l; if (r < h.length && rank(h[r]) > rank(h[m])) m = r; if (m === i) break; [h[m], h[i]] = [h[i], h[m]]; i = m; } };
    items.forEach((x) => { h.push(x); up(h.length - 1); });
    return { h, pop() { const top = h[0]; const last = h.pop(); if (h.length) { h[0] = last; down(0); } return top; } };
  }
  const alertOf = (s) => ({ id: s.id, severity: s.severity, score: s.score, time: s.time.slice(5, 16), source: s.source, event: s.event, status: s.status });
  const logPush = (m) => { const L = state().log; L.unshift(m); L.length = Math.min(L.length, 8); };

  function record(text, when, status) {
    const st = state(), key = text.trim();
    let r = st.cache && st.cache[key];
    if (r) st.hits++; else { st.misses++; r = analyze(text); st.cache = st.cache || {}; const ks = Object.keys(st.cache); if (ks.length >= 50) delete st.cache[ks[0]]; st.cache[key] = r; }
    const when2 = when || new Date(), top = r.findings[0];
    const hostRisky = r.links.find((l) => l.risk !== "SAFE");
    const geo = hostRisky ? GEO[tldOf(hostRisky.host)] || GEO.com : GEO.none;
    const s = { id: st.next++, time: fmt(when2), text: key.slice(0, 600), score: r.score, verdict: r.verdict, severity: r.severity, findings: r.findings.length, tags: r.findings.map((f) => f.title),
      snippet: key.replace(/\s+/g, " ").slice(0, 90), result: r, status: status || "New", source: hostRisky ? hostRisky.host : "message", event: top ? top.title : "Clean message", geo };
    st.scans.push(s);
    if (s.score >= 60) logPush(`insert #${s.id} (${s.severity}, ${s.score})`);
    if (s.score >= 85) r.links.filter((l) => l.risk === "DANGEROUS" && !isIp(l.host) && !isSafe(l.host)).forEach((l) => { if (!isBlocked(l.host)) st.blocked[l.host] = { auto: true, reason: "auto: score " + s.score }; });
    return s;
  }

  /* ---------- demo data ---------- */
  const DEMO = [
    "URGENT: Your PayPal account is suspended. Verify your password now: http://paypal-secure-verify.xyz/login?id=",
    "HBL ALERT!!! Account blocked. Verify now http://192.168.44.12/hbl-login and share your OTP and CNIC.",
    "From: Amazon Support <help@amaz0n-orders.top>\nSubject: Refund\nDear customer, claim your refund within 24 hours: https://amaz0n-orders.top/refund",
    "From: Microsoft <no-reply@micros0ft-security.click>\nYour password expires today. Confirm your identity: https://micros0ft-security.click/reset",
    "Congratulations! You are a lottery winner. Claim your prize at http://bit.ly/3xPrize now!!!",
    "Easypaisa: your account is limited. Confirm your PIN at http://easypaisa-verify.work/pin immediately.",
    "Netflix: payment failed, update your card number at https://netflix-billing.tk/update within 24 hours.",
    "Meeting moved to 4pm tomorrow. Draft is at https://docs.google.com/document/d/abc123. Thanks!",
    "Hi Ali, lunch on Friday? Let me know what works.",
    "Your Apple ID was locked. Sign in to restore: https://apple-id-support.icu/signin urgent",
    "Reminder: team standup at 10am. Agenda: https://www.google.com/calendar",
    "Hi team, the quarterly report is attached. Let me know if you have questions.",
    "Your order has shipped. Track it at https://www.amazon.com/orders. Thanks for shopping!",
    "Dinner at 8? I booked the usual place.",
    "Dear customer, your refund is ready. Please check your account.",
    "Final notice: your subscription expires soon. Renew at http://bit.ly/renew-now",
    "Dear user, unauthorized activity was detected. Please review your account.",
    "JazzCash: unauthorized activity detected. Share your OTP to keep your account: http://jazzcash-help.xyz"
  ];
  function seed(n) {
    const st = state(), now = Date.now();
    for (let i = 0; i < n; i++) {
      const base = DEMO[Math.floor(Math.random() * DEMO.length)], text = base.endsWith("id=") ? base + Math.floor(1000 + Math.random() * 9000) : base;
      const when = new Date(now - Math.random() * 7 * 864e5);
      const r = Math.random();
      record(text, when, r < 0.55 ? "New" : r < 0.75 ? "Investigating" : r < 0.93 ? "Resolved" : "False positive");
    }
    st.scans.sort((a, b) => a.time.localeCompare(b.time)).forEach((s, i) => (s.id = i + 1));
    st.next = st.scans.length + 1;
    ["paypal-secure-verify.xyz", "amaz0n-orders.top"].forEach((d) => { if (!st.blocked[d]) st.blocked[d] = { auto: true, reason: "auto: seeded demo" }; });
  }

  /* ---------- views ---------- */
  function stats(range) {
    const st = state(), now = Date.now(), lim = range ? (range === 1 ? 864e5 : range * 864e5) : Infinity;
    const all = st.scans, sc = all.filter((s) => now - toD(s.time) < lim), th = sc.filter((s) => s.verdict !== "Safe");
    const day = (a, from, to) => a.filter((s) => now - toD(s.time) >= from && now - toD(s.time) < to);
    const t24 = day(all, 0, 864e5).filter((s) => s.verdict !== "Safe").length, tPrev = day(all, 864e5, 2 * 864e5).filter((s) => s.verdict !== "Safe").length;
    const open = (s) => s.status === "New" || s.status === "Investigating";
    const count = (arr, f) => { const m = {}; arr.forEach((x) => f(x).forEach((k) => (m[k] = (m[k] || 0) + 1))); return Object.entries(m).sort((a, b) => b[1] - a[1]); };
    const nb = range === 1 ? 8 : range === 30 ? 15 : 7, span = (range === 1 ? 864e5 : range === 30 ? 30 * 864e5 : 7 * 864e5) / nb;
    const trend = Array.from({ length: nb }, (_, i) => {
      const to = now - (nb - 1 - i) * span, from = to - span, d = new Date(to), b = all.filter((s) => { const t = +toD(s.time); return t > from && t <= to; });
      const thr = b.filter((s) => s.verdict !== "Safe");
      return { label: range === 1 ? pad(d.getHours()) + ":00" : pad(d.getMonth() + 1) + "/" + pad(d.getDate()), safe: b.length - thr.length, threats: thr.length,
        dangerous: b.filter((s) => s.verdict === "High Risk").length, suspicious: b.filter((s) => s.verdict === "Suspicious").length,
        critical: thr.filter((s) => s.severity === "Critical").length, high: thr.filter((s) => s.severity === "High").length, medium: thr.filter((s) => s.severity === "Medium").length };
    });
    const cats = count(th, (s) => s.tags).map(([name, c]) => ({ name, count: c }));
    const doms = count(th, (s) => s.result.links.filter((l) => l.risk !== "SAFE").map((l) => l.host)).slice(0, 5).map(([name, c]) => ({ name, count: c }));
    const orig = {}; th.forEach((s) => { const g = s.geo; orig[g[1]] = orig[g[1]] || { name: g[0], code: g[1], lat: g[2], lon: g[3], count: 0 }; orig[g[1]].count++; });
    const origins = Object.values(orig).sort((a, b) => b.count - a.count);
    const avg = sc.length ? Math.round(sc.reduce((a, s) => a + s.score, 0) / sc.length) : 0;
    const sevN = (n) => th.filter((s) => s.severity === n).length;
    const insights = th.length ? [`${cats[0] ? cats[0].name : "Threats"} is the top signal.`, origins[0] ? `Most threats come from ${origins[0].name}.` : "", doms[0] ? `${doms[0].name} was flagged most.` : ""].filter(Boolean) : ["Nothing to report yet."];
    const brandCt = count(th, (s) => s.result.brands).map(([name, c]) => ({ name: name[0].toUpperCase() + name.slice(1), count: c })).slice(0, 5);
    const pipe = ["New", "Investigating", "Resolved", "False positive"].map((status) => { const a = th.filter((s) => s.status === status); return { status, total: a.length, critical: a.filter((s) => s.severity === "Critical").length, high: a.filter((s) => s.severity === "High").length, medium: a.filter((s) => s.severity === "Medium").length, low: a.filter((s) => s.severity === "Low").length }; });
    return {
      kpis: { total: sc.length, threats: th.length, avgScore: avg, scansToday: day(all, 0, 864e5).length, threatsToday: t24, threatsDelta: tPrev ? Math.round(((t24 - tPrev) / tPrev) * 100) : null,
        cleanRate: sc.length ? Math.round(((sc.length - th.length) / sc.length) * 100) : 0, critical: sc.filter((s) => s.score >= 85).length, openAlerts: th.filter(open).length, blocked: Object.keys(st.blocked).length },
      verdicts: { safe: sc.length - th.length, suspicious: sc.filter((s) => s.verdict === "Suspicious").length, dangerous: sc.filter((s) => s.verdict === "High Risk").length },
      trend, categories: cats, domains: doms, origins, insights,
      severity: ["Critical", "High", "Medium", "Low"].map((name) => ({ name, percent: th.length ? Math.round((sevN(name) / th.length) * 100) : 0 })),
      accuracy: { confirmed: th.filter((s) => s.status === "Resolved").length, falsePositives: th.filter((s) => s.status === "False positive").length,
        autoBlocked: Object.values(st.blocked).filter((b) => b.auto).length, pending: th.filter(open).length },
      feed: th.slice(-6).reverse().map((s) => ({ severity: s.severity, source: s.source, event: s.event, code: s.geo[1], time: PG.ago(s.time) })), brands: brandCt, pipeline: pipe };
  }
  const health = () => { const st = state(), t = st.hits + st.misses; return { engine: { rules: RULES }, store: "file", blocklist: { size: Object.keys(st.blocked).length },
    heap: { pending: st.scans.filter((s) => s.verdict !== "Safe" && s.status === "New").length }, cache: { hits: st.hits, misses: st.misses, size: Object.keys(st.cache || {}).length, capacity: 50, hitRate: t ? Math.round((st.hits / t) * 100) : 0 } }; };

  function alerts() {
    const st = state(), th = st.scans.filter((s) => s.verdict !== "Safe"), open = th.filter((s) => s.status === "New" || s.status === "Investigating");
    const newOnes = th.filter((s) => s.status === "New").map((s) => ({ id: s.id, severity: s.severity, score: s.score, event: s.event }));
    const hp = heapOf(newOnes), n = hp.h.length;
    return { alerts: th.slice().sort((a, b) => rank(b) - rank(a)).map(alertOf), total: th.length,
      bySeverity: { Low: open.filter((s) => s.severity === "Low").length, Medium: open.filter((s) => s.severity === "Medium").length, High: open.filter((s) => s.severity === "High").length, Critical: open.filter((s) => s.severity === "Critical").length },
      heap: { size: n, height: n ? Math.floor(Math.log2(n)) : 0, nodes: hp.h.slice(0, 15).map((x, i) => ({ i, ...x })), log: st.log.slice() } };
  }

  function domains() {
    const st = state(), map = {};
    st.scans.forEach((s) => s.result.links.filter((l) => l.risk !== "SAFE").forEach((l) => {
      const d = map[l.host] = map[l.host] || { domain: l.host, first: s.time, last: s.time, scans: 0, maxScore: 0, link: l, sev: "Low", ctx: s };
      d.scans++; d.maxScore = Math.max(d.maxScore, s.score); if (s.time < d.first) d.first = s.time; if (s.time > d.last) d.last = s.time;
    }));
    const rows = Object.values(map).map((d) => {
      const l = d.link, ip = isIp(d.domain), tld = tldOf(d.domain);
      const category = ip ? "IP Address" : l.kind || (SHORT.includes(d.domain) ? "Link Shortener" : BAD_TLD.includes(tld) ? "Suspicious TLD" : "Other");
      const act = isSafe(d.domain) ? "Safe" : isBlocked(d.domain) ? "Blocked" : "Open";
      const signals = [ip && "ip address", l.brand && "brand: " + l.brand, BAD_TLD.includes(tld) && "." + tld, SHORT.includes(d.domain) && "shortener"].filter(Boolean);
      return { domain: d.domain, risk: Math.max(1, Math.min(10, Math.round(d.maxScore / 10))), impact: levelOf(d.maxScore), category, brand: l.brand || "", legit: l.brand ? l.brand + ".com" : "",
        signature: l.brand ? d.domain.replace(l.brand, "*") : "", signals, first: d.first, last: d.last, scans: d.scans, maxScore: d.maxScore, action: act, tld,
        insight: l.reason + (GEO[tld] ? ". Hosted around " + GEO[tld][0] + " (simulated)." : ".") };
    }).sort((a, b) => b.risk - a.risk);
    const cm = {}; rows.forEach((r) => { cm[r.category] = cm[r.category] || { name: r.category, total: 0, active: 0 }; cm[r.category].total++; if (r.action === "Open") cm[r.category].active++; });
    return { rows, categories: Object.values(cm).sort((a, b) => b.total - a.total), tlds: [...new Set(rows.map((r) => r.tld))].sort() };
  }
  const normHost = (b) => { const h = hostOf((b || "").trim()); if (!h || !h.includes(".")) throw new Error("Enter a valid domain, like evil-site.xyz"); return h.replace(/^www\./, ""); };

  function blocklist(suffix) {
    const st = state(), all = Object.keys(st.blocked).sort(), tlds = {};
    all.forEach((d) => { const t = d.split(".").pop(); tlds[t] = (tlds[t] || 0) + 1; });
    const list = suffix ? all.filter((d) => d.endsWith("." + suffix)) : all;
    return { size: all.length, tlds, entries: list.map((d) => ({ domain: d, auto: st.blocked[d].auto, reason: st.blocked[d].reason })), safe: st.safe.slice() };
  }
  function check(host) {
    const h = normHost(host), st = state(), labels = h.split(".").reverse();
    const rule = isBlocked(h), safe = isSafe(h);
    let path = 0;
    Object.keys(st.blocked).forEach((d) => { const dl = d.split(".").reverse(); let k = 0; while (k < dl.length && k < labels.length && dl[k] === labels[k]) k++; path = Math.max(path, k); });
    return { labels, path: labels.slice(0, path), blocked: !!rule && !safe, rule: rule || "", safe };
  }

  /* ---------- router ---------- */
  function handle(path, method, body) {
    return new Promise((res, rej) => setTimeout(() => {
      try { const out = route(path, method || "GET", body || ""); res(out === undefined ? {} : JSON.parse(JSON.stringify(out))); } catch (e) { rej(e); }
    }, 80));
  }
  function route(path, method, body) {
    const u = new URL(path, "http://x"), p = u.pathname, q = u.searchParams, st = state();
    let m, out;
    if (p === "/api/stats") out = stats(+q.get("range") || 0);
    else if (p === "/api/health") out = health();
    else if (p === "/api/scan" && method === "POST") { if (!body.trim()) throw new Error("Nothing to scan"); const s = record(body); out = { id: s.id, ...s.result }; }
    else if (p === "/api/history" && method === "DELETE") { st.scans = []; st.log = []; st.cache = {}; st.hits = st.misses = 0; out = { ok: true }; }
    else if (p === "/api/history") out = st.scans.slice().reverse().slice(0, +q.get("limit") || 1000).map(({ id, time, score, verdict, severity, findings, tags, snippet }) => ({ id, time, score, verdict, severity, findings, tags, snippet }));
    else if ((m = p.match(/^\/api\/scans\/(\d+)$/))) { const s = st.scans.find((x) => x.id === +m[1]); if (!s) throw new Error("Scan not found"); out = { id: s.id, ...s.result }; }
    else if (p === "/api/seed") { seed(+q.get("n") || 36); out = { ok: true }; }
    else if (p === "/api/alerts") out = alerts();
    else if (p === "/api/alerts/next") {
      const hp = heapOf(st.scans.filter((s) => s.verdict !== "Safe" && s.status === "New").map((s) => ({ id: s.id, severity: s.severity, score: s.score, event: s.event })));
      const top = hp.h.length ? hp.pop() : null;
      if (top) { st.scans.find((s) => s.id === top.id).status = "Investigating"; logPush(`extract-max #${top.id} (${top.severity}, ${top.score})`); }
      out = { triaged: top };
    }
    else if ((m = p.match(/^\/api\/alerts\/(\d+)\/status$/))) { const s = st.scans.find((x) => x.id === +m[1]); if (!s) throw new Error("Alert not found"); s.status = body.trim(); logPush(`status #${s.id}: ${s.status}`); out = { ok: true }; }
    else if (p === "/api/domains") out = domains();
    else if (p === "/api/domains/safe") {
      const d = normHost(method === "DELETE" ? q.get("domain") : body);
      if (method === "DELETE") st.safe = st.safe.filter((x) => x !== d); else { if (!st.safe.includes(d)) st.safe.push(d); delete st.blocked[d]; }
      out = { ok: true };
    }
    else if (p === "/api/blocklist/check") out = check(q.get("host"));
    else if (p === "/api/blocklist") {
      if (method === "POST") { const d = normHost(body); st.blocked[d] = { auto: false, reason: "" }; st.safe = st.safe.filter((x) => x !== d); out = { ok: true }; }
      else if (method === "DELETE") { delete st.blocked[normHost(q.get("domain"))]; out = { ok: true }; }
      else out = blocklist(q.get("suffix") || "");
    }
    else throw new Error("Unknown request");
    save();
    return out;
  }

  return { handle, forced: () => location.protocol === "file:" };
})();
window.PGMock = PGMock;
