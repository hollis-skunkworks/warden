// Warden connect page. Every value shown is set with textContent; nothing from the API becomes markup.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  // Relative to this page, so Warden works behind a path prefix.
  var base = new URL(".", window.location.href);
  var params = new URLSearchParams(window.location.search);
  var code = (params.get("code") || params.get("user_code") || "").trim().toUpperCase();
  var current = null;

  function status(text, cls) {
    var el = $("status");
    el.textContent = text;
    el.className = "card " + (cls || "muted");
    el.hidden = false;
  }

  function api(method, path, body) {
    var opts = { method: method, credentials: "same-origin", headers: { "X-Requested-With": "warden-connect", "Accept": "application/json" } };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    return fetch(new URL(path, base), opts).then(function (res) {
      return res.text().then(function (t) {
        var data = null;
        try { data = t ? JSON.parse(t) : null; } catch (e) { data = null; }
        return { status: res.status, data: data };
      });
    });
  }

  function message(data, fallback) {
    if (data && data.error && typeof data.error === "object" && data.error.message) { return data.error.message; }
    if (data && data.message) { return data.message; }
    return fallback;
  }

  function fact(dl, name, value) {
    if (value === undefined || value === null || value === "") { return; }
    var dt = document.createElement("dt");
    dt.textContent = name;
    var dd = document.createElement("dd");
    dd.textContent = value;
    dl.appendChild(dt);
    dl.appendChild(dd);
  }

  function show(p) {
    current = p;
    var dl = $("facts");
    dl.textContent = "";
    if (p.type === "device") {
      fact(dl, "Request", "Device sign-in");
    } else {
      fact(dl, "Request", "Connect an app to a service");
    }
    fact(dl, "Who asks", p.principal + " (" + p.kind + ")");
    fact(dl, "Name", p.display);
    fact(dl, "Filed by", p.requester);
    fact(dl, "Service", p.audience);
    fact(dl, "Scopes", (p.scopes || []).join(", "));
    if (p.ttl_seconds) { fact(dl, "Grant lifetime", Math.round(p.ttl_seconds / 86400) + " days"); }
    fact(dl, "Purpose", p.purpose);
    fact(dl, "User code", p.user_code);
    fact(dl, "Expires", new Date(p.expires_at).toLocaleString());
    var warn = $("warning");
    if (p.principal_exists && p.type !== "device") {
      warn.textContent = p.principal + " already exists. Approving gives whoever started this request a new credential for it. Approve only if you started it.";
      warn.hidden = false;
    } else {
      warn.hidden = true;
    }
    $("request").hidden = false;
    $("status").hidden = true;
  }

  function lookup() {
    $("code-form").hidden = true;
    $("login-form").hidden = true;
    $("request").hidden = true;
    if (!code) {
      status("Enter the user code the app showed you.");
      $("code-form").hidden = false;
      return;
    }
    status("Looking up " + code + "...");
    api("GET", "api/v1/connections/pending?code=" + encodeURIComponent(code)).then(function (r) {
      if (r.status === 401) {
        status("Sign in to continue.");
        $("login-form").hidden = false;
        return;
      }
      if (r.status !== 200) {
        status(message(r.data, "Lookup failed (" + r.status + ")."), "bad");
        return;
      }
      var list = (r.data && r.data.pending) || [];
      if (list.length === 0) {
        status("No pending request has code " + code + ". It may have been decided already or expired.", "bad");
        $("code-form").hidden = false;
        return;
      }
      show(list[0]);
    }, function () { status("Warden is not reachable.", "bad"); });
  }

  function decide(allow) {
    if (!current) { return; }
    $("approve").disabled = true;
    $("deny").disabled = true;
    var path = "api/v1/connections/" + encodeURIComponent(current.request_id) + (allow ? "/approve" : "/deny");
    api("POST", path, {}).then(function (r) {
      $("request").hidden = true;
      if (r.status === 200) {
        status(allow ? "Approved. You can close this window; the app finishes connecting on its own." : "Denied. Nothing was granted.", allow ? "ok" : "muted");
        try { if (window.opener) { window.setTimeout(function () { window.close(); }, 1500); } } catch (e) { /* not ours to close */ }
        return;
      }
      status(message(r.data, "The decision failed (" + r.status + ")."), "bad");
    }, function () { status("Warden is not reachable.", "bad"); });
  }

  $("code-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    code = $("code").value.trim().toUpperCase();
    lookup();
  });
  $("login-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    api("POST", "api/login", { username: $("username").value, password: $("password").value }).then(function (r) {
      $("password").value = "";
      if (r.status === 200 || r.status === 201) {
        lookup();
        return;
      }
      status(message(r.data, "Sign-in failed."), "bad");
    }, function () { status("Warden is not reachable.", "bad"); });
  });
  $("approve").addEventListener("click", function () { decide(true); });
  $("deny").addEventListener("click", function () { decide(false); });
  lookup();
})();
