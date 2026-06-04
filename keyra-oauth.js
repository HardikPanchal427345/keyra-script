/* KEYRA OAuth / Verify (vanilla browser)
 * Matches simsecure-auth-session + get-started-simsecure hosted authorize UI.
 *
 * - Start: POST {authOrigin}/verify/start (PKCE S256)
 * - Popup: postMessage from authorize UI origin with type KEYRA_AUTH_SUCCESS
 * - Token: POST {authOrigin}/oauth/token
 *
 * Global API:
 *   window.KeyraOAuth.attach(options)
 *   window.KeyraOAuth.completeRedirectCallback(options)  // after redirect mode
 */
(function () {
  "use strict";

  var STORAGE_KEY = "keyra:oauth:flow:v2";
  var SUCCESS_MSG = "KEYRA_AUTH_SUCCESS";
  var ERROR_MSG = "KEYRA_AUTH_ERROR";

  function nowMs() {
    return Date.now();
  }

  function randomState() {
    if (window.crypto && typeof crypto.randomUUID === "function") {
      return crypto.randomUUID();
    }
    return randomBase64url(24);
  }

  function base64urlEncode(bytes) {
    var binary = "";
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    var b64 = btoa(binary);
    return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function randomBytes(len) {
    if (!window.crypto || typeof crypto.getRandomValues !== "function") {
      throw new Error("WebCrypto unavailable: window.crypto.getRandomValues is missing");
    }
    var a = new Uint8Array(len);
    crypto.getRandomValues(a);
    return a;
  }

  function randomBase64url(lenBytes) {
    return base64urlEncode(randomBytes(lenBytes));
  }

  function utf8Bytes(str) {
    if (typeof TextEncoder === "undefined") {
      throw new Error("TextEncoder is missing (unsupported browser/runtime)");
    }
    return new TextEncoder().encode(str);
  }

  function sha256(bytes) {
    if (!window.crypto || !crypto.subtle || typeof crypto.subtle.digest !== "function") {
      var hint = window.isSecureContext
        ? "This browser does not expose crypto.subtle."
        : "crypto.subtle is only available in secure contexts (HTTPS or http://localhost).";
      throw new Error("WebCrypto digest unavailable for PKCE. " + hint);
    }
    return crypto.subtle.digest("SHA-256", bytes).then(function (buf) {
      return new Uint8Array(buf);
    });
  }

  function buildPkceChallenge(verifier) {
    return sha256(utf8Bytes(verifier)).then(function (hashBytes) {
      return base64urlEncode(hashBytes);
    });
  }

  function readJson(url, init) {
    return fetch(url, init).then(function (res) {
      return res
        .json()
        .catch(function () {
          return {};
        })
        .then(function (json) {
          if (!res.ok) {
            var msg =
              json.error_description || json.message || json.error || "Request failed (" + res.status + ")";
            throw new Error(msg);
          }
          return json;
        });
    });
  }

  function writeStorage(value) {
    try {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(value));
    } catch (e) { }
  }

  function readStorage() {
    try {
      var raw = sessionStorage.getItem(STORAGE_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (e) {
      return null;
    }
  }

  function clearStorage() {
    try {
      sessionStorage.removeItem(STORAGE_KEY);
    } catch (e) { }
  }

  function isMobileDevice() {
    return /Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent || "");
  }

  function resolveTransportMode(requestedMode) {
    var mode = String(requestedMode || "auto").trim();
    if (mode === "popup" || mode === "redirect") return mode;
    return isMobileDevice() ? "redirect" : "popup";
  }

  function centerPopup(url, w, h) {
    var dualScreenLeft = window.screenLeft !== undefined ? window.screenLeft : window.screenX;
    var dualScreenTop = window.screenTop !== undefined ? window.screenTop : window.screenY;
    var width = window.innerWidth || document.documentElement.clientWidth || screen.width;
    var height = window.innerHeight || document.documentElement.clientHeight || screen.height;
    var left = Math.max(0, width / 2 - w / 2 + dualScreenLeft);
    var top = Math.max(0, height / 2 - h / 2 + dualScreenTop);
    var features =
      "popup=yes,width=" +
      w +
      ",height=" +
      h +
      ",top=" +
      Math.floor(top) +
      ",left=" +
      Math.floor(left);
    return window.open(url, "keyra_verify_popup", features);
  }

  function exchangeCodeForTokenAndMaybeUserinfo(args) {
    var stored = args.stored;
    var opts = args.opts;
    var code = args.code;

    return readJson(stored.authOrigin + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code: code,
        redirect_uri: stored.redirectUri,
        code_verifier: stored.verifier,
        client_id: stored.clientId,
      }),
    }).then(function (tokenRes) {
      var accessToken = tokenRes.access_token || tokenRes.accessToken;
      if (!accessToken) throw new Error("Missing access_token from /oauth/token");

      var result = {
        access_token: accessToken,
        verification_token: accessToken,
        token_type: tokenRes.token_type || "Bearer",
        expires_in: tokenRes.expires_in,
        user: tokenRes.user || null,
        raw: tokenRes,
      };

      if (opts.fetchUserinfo === false) return result;

      return fetch(stored.authOrigin + "/oauth/userinfo", {
        headers: { Authorization: "Bearer " + accessToken },
      })
        .then(function (r) {
          var ct = String(r.headers.get("content-type") || "");
          if (!r.ok) {
            return r
              .text()
              .catch(function () {
                return "";
              })
              .then(function (bodyText) {
                return {
                  __keyra_userinfo_error: true,
                  status: r.status,
                  contentType: ct || null,
                  body: bodyText ? bodyText.slice(0, 2000) : "",
                };
              });
          }
          return r.json().catch(function () {
            return null;
          });
        })
        .then(function (userinfo) {
          if (userinfo && userinfo.__keyra_userinfo_error) {
            result.userinfo = null;
            result.userinfoError = userinfo;
          } else {
            result.userinfo = userinfo;
          }
          return result;
        })
        .catch(function (err) {
          result.userinfo = null;
          result.userinfoError = {
            __keyra_userinfo_error: true,
            message: err && err.message ? err.message : String(err),
          };
          return result;
        });
    });
  }

  function startVerification(opts, state, verifier, codeChallenge, transportMode) {
    var authOrigin = String(opts.authOrigin || "").replace(/\/+$/g, "");
    var clientId = String(opts.clientId || "").trim();
    var redirectUri = String(opts.redirectUri || "").trim();
    var scope = String(opts.scope || "verify").trim();
    var timeoutMs = Number(opts.timeoutMs || 2 * 60 * 1000);

    return readJson(authOrigin + "/verify/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: clientId,
        redirect_uri: redirectUri,
        state: state,
        response_type: "code",
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        scope: scope,
        mode: transportMode,
      }),
    }).then(function (startRes) {
      var authorizeUrl = startRes.authorize_url || startRes.authorizeUrl;
      if (!authorizeUrl) throw new Error("Missing authorize_url from /verify/start");

      var authorizeOrigin;
      try {
        authorizeOrigin = new URL(authorizeUrl).origin;
      } catch (e) {
        throw new Error("Invalid authorize_url from /verify/start");
      }

      var startedAt = nowMs();
      writeStorage({
        state: state,
        verifier: verifier,
        authOrigin: authOrigin,
        clientId: clientId,
        redirectUri: redirectUri,
        authorizeOrigin: authorizeOrigin,
        verificationId: startRes.verification_id || startRes.auth_request_id || null,
        startedAt: startedAt,
        expiresAt: startedAt + timeoutMs,
        transportMode: transportMode,
      });

      return {
        authorizeUrl: authorizeUrl,
        authorizeOrigin: authorizeOrigin,
        state: state,
        verificationId: startRes.verification_id || startRes.auth_request_id || null,
      };
    });
  }

  function runPopupFlow(opts, start) {
    var onSuccess = typeof opts.onSuccess === "function" ? opts.onSuccess : function () { };
    var onError = typeof opts.onError === "function" ? opts.onError : function () { };
    var timeoutMs = Number(opts.timeoutMs || 2 * 60 * 1000);
    var popupWidth = Number(opts.popupWidth || 520);
    var popupHeight = Number(opts.popupHeight || 720);
    var done = false;
    var verificationReceived = false;

    var popup = centerPopup(start.authorizeUrl, popupWidth, popupHeight);
    if (!popup) {
      clearStorage();
      onError(new Error("Popup blocked by browser"));
      return;
    }

    var done = false;

    function finishSuccess(result) {
      if (done) return;
      done = true;
      cleanup();
      clearStorage();
      try {
        popup.close();
      } catch (e) { }
      onSuccess(result);
    }

    function finishError(err) {
      if (done) return;
      done = true;
      cleanup();
      clearStorage();
      try {
        popup.close();
      } catch (e) { }
      onError(err instanceof Error ? err : new Error(String(err)));
    }

    function cleanup() {
      try {
        clearTimeout(timer);
      } catch (e) { }
      try {
        clearInterval(closePoll);
      } catch (e) { }
      window.removeEventListener("message", onMessage);
    }

    var timer = setTimeout(function () {
      finishError(new Error("Timed out waiting for KEYRA verification"));
    }, timeoutMs);

    var closePoll = setInterval(function () {
      if (done) return;

      try {
        if (popup.closed) {

          // Popup already sent success message.
          // Ignore closure and wait for token exchange.
          if (verificationReceived) {
            return;
          }

          finishError(
            new Error("Popup closed before verification completed")
          );
        }
      } catch (e) { }
    }, 400);

    function onMessage(event) {
      if (done) return;

      if (String(event.origin || "") !== String(start.authorizeOrigin || "")) {
        return;
      }

      var payload = event.data || {};

      if (payload.type === ERROR_MSG) {
        finishError(new Error(payload.error || "Verification was denied"));
        return;
      }

      if (
        payload.type !== SUCCESS_MSG ||
        !payload.code ||
        String(payload.state || "") !== String(start.state)
      ) {
        return;
      }

      // IMPORTANT:
      // We have received a valid success response from the popup.
      // The popup is expected to close now.
      verificationReceived = true;

      var stored = readStorage();

      if (!stored) {
        finishError(new Error("Missing PKCE session state"));
        return;
      }

      exchangeCodeForTokenAndMaybeUserinfo({
        stored: stored,
        opts: opts,
        code: String(payload.code),
      })
        .then(finishSuccess)
        .catch(finishError);
    }

    window.addEventListener("message", onMessage);
  }

  function runRedirectFlow(start) {
    window.location.href = start.authorizeUrl;
  }

  function tryAutoCompleteRedirectFromUrl(opts) {
    var params = new URLSearchParams(window.location.search || "");
    var code = params.get("code");
    var state = params.get("state");
    if (!code || !state) return false;

    // Popup completion is handled by get-started /oauth/authorize/success via postMessage.
    if (window.opener && !window.opener.closed) return false;

    var stored = readStorage();
    if (!stored || String(stored.state || "") !== String(state)) return false;
    if (stored.expiresAt && stored.expiresAt <= nowMs()) {
      clearStorage();
      return false;
    }

    var onSuccess = typeof opts.onSuccess === "function" ? opts.onSuccess : function () { };
    var onError = typeof opts.onError === "function" ? opts.onError : function () { };

    exchangeCodeForTokenAndMaybeUserinfo({ stored: stored, opts: opts, code: code })
      .then(function (result) {
        clearStorage();
        try {
          var clean = new URL(window.location.href);
          clean.searchParams.delete("code");
          clean.searchParams.delete("state");
          window.history.replaceState({}, document.title, clean.pathname + clean.search + clean.hash);
        } catch (e) { }
        onSuccess(result);
      })
      .catch(function (err) {
        clearStorage();
        onError(err);
      });

    return true;
  }

  function attach(opts) {
    if (!opts) throw new Error("KeyraOAuth.attach requires options");
    var authOrigin = String(opts.authOrigin || "").replace(/\/+$/g, "");
    var clientId = String(opts.clientId || "").trim();
    var redirectUri = String(opts.redirectUri || "").trim();

    if (!authOrigin || !clientId || !redirectUri) {
      throw new Error("authOrigin, clientId, and redirectUri are required");
    }

    var button = opts.button || null;
    if (!button && opts.selector) button = document.querySelector(String(opts.selector));
    if (!button) throw new Error("button (element) or selector is required");

    var onSuccess = typeof opts.onSuccess === "function" ? opts.onSuccess : function () { };
    var onError = typeof opts.onError === "function" ? opts.onError : function () { };

    if (opts.autoCompleteRedirect !== false) {
      tryAutoCompleteRedirectFromUrl(opts);
    }

    button.addEventListener("click", function () {
      var active = readStorage();
      if (active && active.expiresAt && active.expiresAt > nowMs()) {
        onError(new Error("A KEYRA flow is already in progress"));
        return;
      }

      var state = randomState();
      var verifier = randomBase64url(32);
      var transportMode = resolveTransportMode(opts.mode);

      buildPkceChallenge(verifier)
        .then(function (codeChallenge) {
          return startVerification(opts, state, verifier, codeChallenge, transportMode);
        })
        .then(function (start) {
          if (transportMode === "redirect") {
            runRedirectFlow(start);
            return;
          }
          runPopupFlow(opts, start);
        })
        .catch(function (err) {
          clearStorage();
          onError(err);
        });
    });

    return function detach() { };
  }

  function completeRedirectCallback(opts) {
    if (!opts) throw new Error("KeyraOAuth.completeRedirectCallback requires options");
    if (!tryAutoCompleteRedirectFromUrl(opts)) {
      var onError = typeof opts.onError === "function" ? opts.onError : function () { };
      onError(new Error("No OAuth redirect callback (?code & ?state) or session state to complete"));
    }
    return readStorage();
  }

  window.KeyraOAuth = window.KeyraOAuth || {};
  window.KeyraOAuth.attach = attach;
  window.KeyraOAuth.completeRedirectCallback = completeRedirectCallback;
})();
