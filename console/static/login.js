// back to a download link that sent us here (only console download paths are accepted)
const next = new URLSearchParams(location.search).get("next") || "";
const dest = /^\/download\/[a-f0-9]{64}\/[^\\]+$/.test(next) ? next : "/";
// A link from another site arrives without the SameSite=Strict cookie. From this page it is sent: signed in already? Go on.
fetch("/api/session", { credentials: "same-origin" }).then((r) => { if (r.ok) location.replace(dest); }).catch(() => {});

document.getElementById("login").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = document.getElementById("err");
  const btn = e.target.querySelector("button");
  err.textContent = "";
  btn.disabled = true;
  try {
    const r = await fetch("/api/login", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: document.getElementById("pw").value }),
    });
    const j = await r.json().catch(() => ({}));
    if (r.ok) {
      document.body.classList.add("unlocking");
      setTimeout(() => (location.href = dest), 650);
      return;
    }
    err.textContent = j.error || "Sign-in failed.";
  } catch {
    err.textContent = "The console did not answer.";
  }
  btn.disabled = false;
});
