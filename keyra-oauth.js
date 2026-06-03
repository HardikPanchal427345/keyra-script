/* KEYRA OAuth/Verify popup + PKCE (S256)
   - global: window.KeyraOAuth.attach(...)
   - callback handling works on the same page as redirect_uri
*/
(function () {
  "use strict";

  var STORAGE_KEY = "keyra:oauth:popup:v1";
  var MSG_TYPE = "keyra:oauth:callback";
  var LS_PREFIX = "keyra:oauth:callback:";

  function nowMs() {
    return Date.now();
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
            var msg = json.error_description || json.message || json.error || "Request failed (" + res.status + ")";
            throw new Error(msg);
          }
          return json;
        });
    });
  }

  function writeStorage(value) {
    try {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(value));
    } catch (e) {}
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
    } catch (e) {}
  }

  function localStorageCallbackKey(state) {
    return LS_PREFIX + String(state || "");
  }

  function writeLocalStorageCallback(state, payload) {
    try {
      localStorage.setItem(localStorageCallbackKey(state), JSON.stringify(payload));
    } catch (e) {}
  }

  function readLocalStorageCallback(state) {
    try {
      var raw = localStorage.getItem(localStorageCallbackKey(state));
      return raw ? JSON.parse(raw) : null;
    } catch (e) {
      return null;
    }
  }

  function clearLocalStorageCallback(state) {
    try {
      localStorage.removeItem(localStorageCallbackKey(state));
    } catch (e) {}
  }

  function centerPopup(url, w, h) {
    var dualScreenLeft = window.screenLeft !== undefined ? window.screenLeft : window.screenX;
    var dualScreenTop = window.screenTop !== undefined ? window.screenTop : window.screenY;
    var width = window.innerWidth || document.documentElement.clientWidth || screen.width;
    var height = window.innerHeight || document.documentElement.clientHeight || screen.height;
    var left = Math.max(0, width / 2 - w / 2 + dualScreenLeft);
    var top = Math.max(0, height / 2 - h / 2 + dualScreenTop);
    // Intentionally omit noopener/noreferrer; some browsers force opener isolation for cross-origin anyway.
    var features =
      "popup=yes,width=" +
      w +
      ",height=" +
      h +
      ",top=" +
      Math.floor(top) +
      ",left=" +
      Math.floor(left);
    return window.open(url, "keyra_oauth", features);
  }

  function isPopupCallbackPage() {
    var params = new URLSearchParams(window.location.search || "");
    return Boolean(params.get("code") && params.get("state"));
  }

  function handlePopupCallbackIfNeeded() {
    if (!isPopupCallbackPage()) return false;
    var params = new URLSearchParams(window.location.search || "");
    var code = params.get("code");
    var state = params.get("state");
    writeLocalStorageCallback(state, {
      type: MSG_TYPE,
      code: code,
      state: state,
      at: nowMs(),
    });
    try {
      if (window.opener) {
        window.opener.postMessage({ type: MSG_TYPE, code: code, state: state, at: nowMs() }, "*");
      }
    } catch (e) {}
    setTimeout(function () {
      try {
        window.close();
      } catch (e) {}
    }, 150);
    return true;
  }

  function isLoopbackHost(hostname) {
    var h = String(hostname || "").toLowerCase();
    return h === "localhost" || h === "127.0.0.1" || h === "[::1]";
  }

  function loopbackOriginsEquivalent(a, b) {
    try {
      var ua = new URL(a);
      var ub = new URL(b);
      return ua.protocol === ub.protocol && ua.port === ub.port && isLoopbackHost(ua.hostname) && isLoopbackHost(ub.hostname);
    } catch (e) {
      return false;
    }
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
          return r
            .json()
            .catch(function () {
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

  function attach(opts) {
    if (!opts) throw new Error("KeyraOAuth.attach requires options");
    var authOrigin = String(opts.authOrigin || "").replace(/\/+$/g, "");
    var clientId = String(opts.clientId || "").trim();
    var redirectUri = String(opts.redirectUri || "").trim();
    var scope = String(opts.scope || "verify").trim();
    var mode = String(opts.mode || "auto").trim();

    if (!authOrigin || !clientId || !redirectUri) {
      throw new Error("authOrigin, clientId, and redirectUri are required");
    }

    var button = opts.button || null;
    if (!button && opts.selector) button = document.querySelector(String(opts.selector));
    if (!button) throw new Error("button (element) or selector is required");

    var popupWidth = Number(opts.popupWidth || 520);
    var popupHeight = Number(opts.popupHeight || 720);
    var timeoutMs = Number(opts.timeoutMs || 2 * 60 * 1000);

    var onSuccess = typeof opts.onSuccess === "function" ? opts.onSuccess : function () {};
    var onError = typeof opts.onError === "function" ? opts.onError : function () {};

    button.addEventListener("click", function () {
      var active = readStorage();
      if (active && active.expiresAt && active.expiresAt > nowMs()) {
        onError(new Error("A KEYRA flow is already in progress"));
        return;
      }

      var state = randomBase64url(24);
      var verifier = randomBase64url(48);

      buildPkceChallenge(verifier)
        .then(function (codeChallenge) {
          var startedAt = nowMs();
          writeStorage({
            state: state,
            verifier: verifier,
            authOrigin: authOrigin,
            clientId: clientId,
            redirectUri: redirectUri,
            callbackOrigin: (function () {
              try {
                return new URL(redirectUri).origin;
              } catch (e) {
                return null;
              }
            })(),
            startedAt: startedAt,
            expiresAt: startedAt + timeoutMs,
          });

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
              mode: mode,
            }),
          });
        })
        .then(function (startRes) {
          var authorizeUrl = startRes.authorize_url || startRes.authorizeUrl;
          if (!authorizeUrl) throw new Error("Missing authorize_url from /verify/start");

          var popup = centerPopup(authorizeUrl, popupWidth, popupHeight);
          if (!popup) throw new Error("Popup blocked by browser");

          var done = false;
          var timer = setTimeout(function () {
            if (done) return;
            done = true;
            clearStorage();
            try {
              popup.close();
            } catch (e) {}
            onError(new Error("Timed out waiting for KEYRA popup"));
          }, timeoutMs);

          function cleanup() {
            try {
              clearTimeout(timer);
            } catch (e) {}
            window.removeEventListener("message", onMessage);
            window.removeEventListener("storage", onStorage);
            try {
              clearInterval(lsPoll);
            } catch (e) {}
          }

          function tryConsumeCallbackPayload(payload, eventOrigin) {
            if (!payload || payload.type !== MSG_TYPE) return false;
            var stored = readStorage();
            if (!stored || !stored.state) return false;
            if (String(payload.state || "") !== String(stored.state)) return false;

            var expectedOrigin = stored.callbackOrigin || window.location.origin;
            if (eventOrigin && eventOrigin !== expectedOrigin && !loopbackOriginsEquivalent(eventOrigin, expectedOrigin)) {
              return false;
            }

            if (done) return true;
            done = true;
            cleanup();
            clearLocalStorageCallback(stored.state);

            var code = String(payload.code || "").trim();
            if (!code) {
              clearStorage();
              onError(new Error("Missing code from popup callback"));
              return true;
            }

            exchangeCodeForTokenAndMaybeUserinfo({ stored: stored, opts: opts, code: code })
              .then(function (result) {
                clearStorage();
                onSuccess(result);
              })
              .catch(function (err) {
                clearStorage();
                onError(err);
              });

            return true;
          }

          function onMessage(event) {
            var data = event.data || {};
             console.log(event.data)
            tryConsumeCallbackPayload(data, event.origin);
          }

          function onStorage(e) {
            if (!e || !e.key) return;
            var stored = readStorage();
            if (!stored || !stored.state) return;
            if (e.key !== localStorageCallbackKey(stored.state)) return;
            var payload = readLocalStorageCallback(stored.state);
            tryConsumeCallbackPayload(payload, stored.callbackOrigin || null);
          }

          var lsPoll = setInterval(function () {
            if (done) return;
            var stored = readStorage();
            if (!stored || !stored.state) return;
            var payload = readLocalStorageCallback(stored.state);
            if (payload) tryConsumeCallbackPayload(payload, stored.callbackOrigin || null);
          }, 250);

          window.addEventListener("message", onMessage);
          window.addEventListener("storage", onStorage);
        })
        .catch(function (err) {
          clearStorage();
          onError(err);
        });
    });

    return function detach() {
      // no-op
    };
  }

  // Popup callback handling: if the hosted UI redirects back to the same page
  // with ?code&state, this will fire and close the popup.
  if (handlePopupCallbackIfNeeded()) return;

  window.KeyraOAuth = window.KeyraOAuth || {};
  window.KeyraOAuth.attach = attach;
})();

