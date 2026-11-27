PG.shell("settings.html");
const $ = (id) => document.getElementById(id), S = PGAuth.session();
$("name").value = S.name; $("email").value = S.email;
const mark = () => document.querySelectorAll("#themeSeg button").forEach((b) => b.classList.toggle("on", b.dataset.th === PGAuth.pref()));
mark();
$("themeSeg").addEventListener("click", (e) => { const b = e.target.closest("[data-th]"); if (b) { PGAuth.setTheme(b.dataset.th); mark(); } });
$("saveName").addEventListener("click", () => { try { PGAuth.updateName($("name").value); PG.toast("Profile saved"); PG.refreshAccount(); } catch (e) { PG.toast(e.message); } });
$("savePw").addEventListener("click", async () => {
  try { await PGAuth.changePassword($("oldPw").value, $("newPw").value); $("oldPw").value = $("newPw").value = ""; PG.toast("Password updated"); }
  catch (e) { PG.toast(e.message); }
});
$("out").addEventListener("click", PGAuth.signOut);
$("del").addEventListener("click", () => { if (confirm("Delete this account? This cannot be undone.")) PGAuth.deleteAccount(); });

PGAuth.eyeify();
