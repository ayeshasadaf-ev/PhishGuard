/* Shared helpers: API calls, formatting, header/footer, polling. */
const PG = (() => {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  async function api(path, { method = "GET", body } = {}) {
    let res = null;
    if (!window.PGMock || !PGMock.forced()) {
      try { res = await fetch(path, { method, headers: { "X-PG": "1", "Content-Type": "text/plain" }, body }); } catch { res = null; }
      if (res && [404,405,501].includes(res.status) && window.PGMock) res = null;
    }
    if (!res) {
      if (!window.PGMock) throw new Error("Could not reach the server.");
      return PGMock.handle(path, method, body);
    }
    let data = null;
    try { data = await res.json(); } catch { /* empty body */ }
    if (!res.ok) throw new Error((data && data.error) || "Request failed (" + res.status + ")");
    return data;
  }

  const toDate = (t) => new Date(String(t).replace(" ", "T"));
  function ago(t) {
    const s = Math.max(0, (Date.now() - toDate(t).getTime()) / 1000);
    if (s < 60) return "just now";
    const u = [[60, "minute"], [3600, "hour"], [86400, "day"]];
    let best = u[0];
    for (const x of u) if (s >= x[0]) best = x;
    const n = Math.floor(s / best[0]);
    return n + " " + best[1] + (n > 1 ? "s" : "") + " ago";
  }

  let toastTimer;
  function toast(msg) {
    let t = $("#toast");
    if (!t) { t = document.createElement("div"); t.id = "toast"; t.className = "toast"; t.setAttribute("role", "status"); document.body.append(t); }
    t.textContent = msg; t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (t.hidden = true), 2400);
  }

  /** Runs fn now and then every `ms`; pauses while the tab is hidden. */
  function poll(fn, ms = 8000) {
    const run = () => { if (!document.hidden) Promise.resolve(fn()).catch(() => {}); };
    run();
    setInterval(run, ms);
  }

  const NAV = [["index.html", "Home"], ["dashboard.html", "Dashboard"], ["intel.html", "Intel"], ["scan.html", "Scan"],
               ["history.html", "History"], ["alerts.html", "Alerts"], ["domains.html", "Domains"]];
  function shell(active) {
    const links = NAV.map(([h, n]) => `<a href="${h}"${h === active ? ' class="on" aria-current="page"' : ""}>${n}</a>`).join("");
    document.body.insertAdjacentHTML("afterbegin",
      `<header class="top"><div class="wrap">
        <a class="brand" href="index.html"><svg viewBox="0 0 24 26" aria-hidden="true"><path d="M12 1 3 4.5v7c0 5.5 3.8 10.3 9 12.5 5.2-2.2 9-7 9-12.5v-7L12 1Z"/></svg><span>PhishGuard</span></a>
        <button class="burger" id="burger" aria-label="Menu" aria-expanded="false">&#9776;</button>
        <nav class="nav" id="nav" aria-label="Main">${links}</nav>
        <div class="acct"><button class="iconbtn" id="themeBtn" aria-label="Toggle light or dark theme"></button><span id="acct"></span></div></div></header>`);
    acctInit();
    document.body.insertAdjacentHTML("beforeend",
      `<footer class="foot wrap">Rule-based checks. Can be wrong, so double-check.</footer><button class="totop" id="totop" aria-label="Back to top">&#8593;</button>`);
    const top = $(".top"), nav = $("#nav"), burger = $("#burger"), tt = $("#totop");
    burger.addEventListener("click", () => { const o = nav.classList.toggle("open"); burger.setAttribute("aria-expanded", o); burger.innerHTML = o ? "&#10005;" : "&#9776;"; });
    nav.addEventListener("click", (e) => { if (e.target.closest("a")) nav.classList.remove("open"); });
    const onScroll = () => { top.classList.toggle("scrolled", scrollY > 8); tt.classList.toggle("show", scrollY > 500); };
    addEventListener("scroll", onScroll, { passive: true }); onScroll();
    tt.addEventListener("click", () => scrollTo({ top: 0, behavior: "smooth" }));
    reveal(); countUp();
  }

  function acctInit() {
    const tb = $("#themeBtn"), paint = () => { const l = document.documentElement.dataset.theme === "light"; tb.innerHTML = l ? "&#9790;" : "&#9728;"; tb.title = l ? "Switch to dark" : "Switch to light"; };
    paint();
    tb.addEventListener("click", () => { PGAuth.setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light"); paint(); });
    refreshAccount();
    document.addEventListener("click", (e) => { const m = $("#acctMenu"); if (!m) return; if (e.target.closest("#acctBtn")) m.hidden = !m.hidden; else if (!e.target.closest("#acctMenu")) m.hidden = true; });
  }
  function refreshAccount() {
    const s = PGAuth.session(), box = $("#acct"); if (!box) return;
    if (!s) { box.innerHTML = `<a class="btn sm pri" href="login.html">Sign in</a>`; return; }
    box.innerHTML = `<div class="acctwrap"><button class="avatar" id="acctBtn" aria-label="Account menu">${esc(s.name.trim()[0].toUpperCase())}</button>
      <div class="acctmenu" id="acctMenu" hidden><div class="who"><b>${esc(s.name)}</b><small>${esc(s.email)}</small></div>
      <a href="settings.html">Settings</a><button id="signout">Sign out</button></div></div>`;
    $("#signout").addEventListener("click", PGAuth.signOut);
  }

  /** Fade-in on scroll for the main blocks of a page. */
  function reveal() {
    const items = $$("main > *, .feat > *").filter((el) => !el.hidden);
    if (!("IntersectionObserver" in window)) return;
    const io = new IntersectionObserver((es) => es.forEach((en) => { if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); } }), { threshold: 0.06 });
    items.forEach((el, i) => { el.classList.add("rv"); el.style.transitionDelay = Math.min(i % 6, 5) * 70 + "ms"; io.observe(el); });
  }

  /** Numbers count up the first time they appear (or when their value changes). */
  function countUp() {
    const seen = new Map();
    const run = (el) => {
      const raw = el.textContent.trim(), m = raw.match(/^(\d+(?:\.\d+)?)(.*)$/);
      if (!m || el.dataset.anim || el.dataset.cu === raw) return;
      const key = (el.parentElement.textContent || "").slice(0, 40) + (el.className || ""), to = parseFloat(m[1]), dec = (m[1].split(".")[1] || "").length;
      if (seen.get(key) === raw) { el.dataset.cu = raw; return; }
      seen.set(key, raw); el.dataset.cu = raw;
      if (matchMedia("(prefers-reduced-motion:reduce)").matches || to === 0) return;
      el.dataset.anim = 1;
      const t0 = performance.now(), dur = 900;
      const step = (t) => { const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3); el.textContent = (to * e).toFixed(dec) + m[2]; if (k < 1) requestAnimationFrame(step); else { el.textContent = raw; delete el.dataset.anim; } };
      requestAnimationFrame(step);
    };
    const scan = () => $$(".kpi .v, .statrow b, .mini b, .cat b").forEach(run);
    new MutationObserver(scan).observe(document.body, { childList: true, subtree: true });
    scan();
  }

  /** Small helpers for building markup. */
  const sevTag = (s) => `<span class="tag sev-${esc(s)}">${esc(s)}</span>`;
  const verdictTag = (v) => `<span class="tag v-${v === "High Risk" ? "High" : esc(v)}">${esc(v)}</span>`;
  const scoreColor = (n) => (n >= 60 ? "var(--danger)" : n >= 30 ? "var(--warn)" : "var(--safe)");
  const panelHead = (title, meta = "") => `<div class="ph"><span>${esc(title)}</span><span class="meta">${meta}</span></div>`;

  function download(name, text) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
    a.download = name; a.click(); URL.revokeObjectURL(a.href);
  }
  const csvCell = (v) => '"' + String(v ?? "").replace(/"/g, '""') + '"';

  return { refreshAccount, $, $$, esc, api, ago, toDate, toast, poll, shell, sevTag, verdictTag, scoreColor, panelHead, download, csvCell };
})();
