/* Browser-side accounts: salted PBKDF2 password hashes kept in localStorage. */
(() => {
  const A = window.PGAuth, enc = new TextEncoder();
  const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
  const unhex = (s) => new Uint8Array(s.match(/../g).map((x) => parseInt(x, 16)));
  async function hash(pw, salt) {
    if (!crypto.subtle) throw new Error("Secure context required. Open the site over https or localhost.");
    const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
    return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unhex(salt), iterations: 150000, hash: "SHA-256" }, key, 256));
  }
  const users = () => A.get("pg.users", {});
  const norm = (e) => String(e || "").trim().toLowerCase();
  const login = (email, u) => A.set("pg.session", { email, name: u.name, at: Date.now() });

  /** Wraps every password field with a show/hide button. */
  A.eyeify = (root = document) => root.querySelectorAll('input[type="password"]').forEach((inp) => {
    const w = document.createElement("span"); w.className = "pwwrap";
    inp.replaceWith(w); w.append(inp);
    const b = document.createElement("button"); b.type = "button"; b.className = "eye"; b.textContent = "Show"; b.setAttribute("aria-label", "Show password");
    b.addEventListener("click", () => { const show = inp.type === "password"; inp.type = show ? "text" : "password"; b.textContent = show ? "Hide" : "Show"; b.setAttribute("aria-label", show ? "Hide password" : "Show password"); });
    w.append(b);
  });
  A.signUp = async (name, email, pw) => {
    email = norm(email); name = String(name || "").trim();
    if (name.length < 2) throw new Error("Enter your name.");
    if (!/^\S+@\S+\.\S+$/.test(email)) throw new Error("Enter a valid email address.");
    if (pw.length < 8) throw new Error("Password must be at least 8 characters.");
    const all = users();
    if (all[email]) throw new Error("An account with this email already exists.");
    const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
    all[email] = { name, salt, hash: await hash(pw, salt), created: Date.now() };
    A.set("pg.users", all); login(email, all[email]);
  };
  A.signIn = async (email, pw) => {
    email = norm(email); const u = users()[email];
    if (!u || (await hash(pw, u.salt)) !== u.hash) throw new Error("Wrong email or password.");
    login(email, u);
  };
  A.updateName = (name) => {
    const s = A.session(), all = users(); name = String(name || "").trim();
    if (name.length < 2) throw new Error("Enter your name.");
    all[s.email].name = name; A.set("pg.users", all); A.set("pg.session", { ...s, name });
  };
  A.changePassword = async (oldPw, newPw) => {
    const s = A.session(), all = users(), u = all[s.email];
    if ((await hash(oldPw, u.salt)) !== u.hash) throw new Error("Current password is wrong.");
    if (newPw.length < 8) throw new Error("New password must be at least 8 characters.");
    u.salt = hex(crypto.getRandomValues(new Uint8Array(16))); u.hash = await hash(newPw, u.salt);
    A.set("pg.users", all);
  };
  A.deleteAccount = () => {
    const s = A.session(), all = users(); delete all[s.email]; A.set("pg.users", all);
    localStorage.removeItem("pg.session"); location.href = "login.html";
  };
})();
