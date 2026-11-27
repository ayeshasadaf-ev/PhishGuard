/* Runs in <head>: applies the saved theme before paint and guards signed-in pages. */
window.PGAuth = (() => {
  const get = (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } };
  const set = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} };
  const pref = () => get("pg.theme", "dark");
  const resolve = (p) => (p === "system" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : p);
  const applyTheme = (p = pref()) => { document.documentElement.dataset.theme = resolve(p); };
  const setTheme = (p) => { set("pg.theme", p); applyTheme(p); };
  const session = () => get("pg.session", null);
  const signOut = () => { try { localStorage.removeItem("pg.session"); } catch {} location.href = "login.html"; };
  applyTheme();
  matchMedia("(prefers-color-scheme: light)").addEventListener?.("change", () => pref() === "system" && applyTheme());
  const me = document.currentScript;
  if (me && me.hasAttribute("data-protected") && !session()) {
    const page = location.pathname.split("/").pop() || "index.html";
    location.replace("login.html?next=" + encodeURIComponent(page));
  }
  return { get, set, pref, resolve, applyTheme, setTheme, session, signOut };
})();
