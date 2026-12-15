// authz WebAuthn native JS: Base64URL helpers for navigator.credentials.create/get (no build chain).
(function () {
  const b64u = {
    toBytes(s) {
      s = s.replace(/-/g, "+").replace(/_/g, "/");
      while (s.length % 4) s += "=";
      const bin = atob(s);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    },
    fromBytes(buf) {
      const bytes = new Uint8Array(buf);
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    },
  };

  function csrf() {
    const m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.content : "";
  }

  async function postJSON(url, body) {
    const res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: body ? JSON.stringify(body) : "{}",
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  function showError(msg) {
    const el = document.getElementById("webauthn-error");
    if (el) { el.textContent = msg; el.style.display = "block"; } else { alert(msg); }
  }

  async function login() {
    try {
      const opts = await postJSON("/portal/webauthn/login/begin");
      const pk = opts.publicKey;
      pk.challenge = b64u.toBytes(pk.challenge);
      (pk.allowCredentials || []).forEach((c) => { c.id = b64u.toBytes(c.id); });
      const cred = await navigator.credentials.get({ publicKey: pk });
      const payload = {
        id: cred.id, rawId: b64u.fromBytes(cred.rawId), type: cred.type,
        response: {
          authenticatorData: b64u.fromBytes(cred.response.authenticatorData),
          clientDataJSON: b64u.fromBytes(cred.response.clientDataJSON),
          signature: b64u.fromBytes(cred.response.signature),
          userHandle: cred.response.userHandle ? b64u.fromBytes(cred.response.userHandle) : null,
        },
        clientExtensionResults: cred.getClientExtensionResults(),
      };
      const done = await postJSON("/portal/webauthn/login/finish", payload);
      window.location.href = done.redirect || "/portal/security";
    } catch (e) { showError("Passkey verification failed: " + e.message); }
  }

  async function passwordless() {
    try {
      const btn = document.getElementById("webauthn-passwordless");
      const rd = btn && btn.getAttribute("data-rd") ? "?rd=" + encodeURIComponent(btn.getAttribute("data-rd")) : "";
      const opts = await postJSON("/portal/webauthn/passwordless/begin");
      const pk = opts.publicKey;
      pk.challenge = b64u.toBytes(pk.challenge);
      const cred = await navigator.credentials.get({ publicKey: pk });
      const payload = {
        id: cred.id, rawId: b64u.fromBytes(cred.rawId), type: cred.type,
        response: {
          authenticatorData: b64u.fromBytes(cred.response.authenticatorData),
          clientDataJSON: b64u.fromBytes(cred.response.clientDataJSON),
          signature: b64u.fromBytes(cred.response.signature),
          userHandle: cred.response.userHandle ? b64u.fromBytes(cred.response.userHandle) : null,
        },
        clientExtensionResults: cred.getClientExtensionResults(),
      };
      const done = await postJSON("/portal/webauthn/passwordless/finish" + rd, payload);
      window.location.href = done.redirect || "/portal/security";
    } catch (e) { showError("Passkey sign-in failed: " + e.message); }
  }

  async function register() {
    try {
      const labelEl = document.getElementById("passkey-label");
      const opts = await postJSON("/portal/webauthn/register/begin");
      const pk = opts.publicKey;
      pk.challenge = b64u.toBytes(pk.challenge);
      pk.user.id = b64u.toBytes(pk.user.id);
      (pk.excludeCredentials || []).forEach((c) => { c.id = b64u.toBytes(c.id); });
      const cred = await navigator.credentials.create({ publicKey: pk });
      const payload = {
        id: cred.id, rawId: b64u.fromBytes(cred.rawId), type: cred.type,
        response: {
          attestationObject: b64u.fromBytes(cred.response.attestationObject),
          clientDataJSON: b64u.fromBytes(cred.response.clientDataJSON),
          transports: cred.response.getTransports ? cred.response.getTransports() : [],
        },
        clientExtensionResults: cred.getClientExtensionResults(),
      };
      const label = labelEl && labelEl.value ? labelEl.value : "Passkey";
      const done = await postJSON("/portal/webauthn/register/finish?label=" + encodeURIComponent(label), payload);
      window.location.href = done.redirect || "/portal/security";
    } catch (e) { showError("Passkey registration failed: " + e.message); }
  }

  document.addEventListener("DOMContentLoaded", function () {
    const l = document.getElementById("webauthn-login");
    if (l) l.addEventListener("click", login);
    const pl = document.getElementById("webauthn-passwordless");
    if (pl) pl.addEventListener("click", passwordless);
    const r = document.getElementById("webauthn-register");
    if (r) r.addEventListener("click", register);
    document.querySelectorAll("[data-copy]").forEach(function (btn) {
      btn.addEventListener("click", function () { navigator.clipboard.writeText(btn.getAttribute("data-copy")); btn.textContent = "Copied"; });
    });
  });
})();
