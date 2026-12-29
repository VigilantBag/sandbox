/* Download interstitial: a link opened from another site (LibreChat) arrives without the console's
   SameSite=Strict session cookie. From this page, on the console's own origin, the cookie is sent:
   check the session, then load the same URL again (now with the cookie), or sign in and come back. */
"use strict";
(async () => {
  const msg = document.getElementById("dl-msg");
  try {
    const r = await fetch("/api/session", { credentials: "same-origin", headers: { "X-Console": "1" } });
    if (r.ok) {
      if (new URLSearchParams(location.search).has("r")) {      // came back here once already: do not loop
        msg.textContent = "Your browser did not send the console sign-in with the download. Open the console and download the file from the Workspaces tab.";
        return;
      }
      msg.textContent = "Starting the download…";
      location.replace(location.pathname + "?r=1");
      return;
    }
  } catch {}
  location.replace("/login?next=" + encodeURIComponent(location.pathname));
})();
