const $ = (id) => document.getElementById(id);
const next = new URLSearchParams(location.search).get("next");
const dest = /^[a-z]+\.html$/.test(next || "") ? next : "dashboard.html";
if (PGAuth.session()) location.replace(dest);
let mode = "in";
function setMode(m) {
  mode = m;
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("on", b.dataset.t === m));
  $("nameRow").hidden = m === "in";
  $("ttl").textContent = m === "in" ? "Welcome back" : "Create your account";
  $("sub").textContent = m === "in" ? "Sign in to your account." : "It takes a few seconds.";
  $("go").textContent = m === "in" ? "Sign in" : "Create account";
  $("pw").autocomplete = m === "in" ? "current-password" : "new-password";
  $("error").hidden = true;
}
async function submit() {
  const btn = $("go"); btn.disabled = true; $("error").hidden = true;
  try {
    if (mode === "in") await PGAuth.signIn($("email").value, $("pw").value);
    else await PGAuth.signUp($("name").value, $("email").value, $("pw").value);
    location.href = dest;
  } catch (e) { $("error").textContent = e.message; $("error").hidden = false; btn.disabled = false; }
}
$("tabs").addEventListener("click", (e) => { const b = e.target.closest("[data-t]"); if (b) setMode(b.dataset.t); });
$("go").addEventListener("click", submit);
document.querySelector(".authbox").addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });

PGAuth.eyeify();
