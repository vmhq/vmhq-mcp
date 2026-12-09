package oauth

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
)

// ConsentDetails carries the display fields for the OAuth consent page.
type ConsentDetails struct {
	RedirectURI    string
	ClientName     string
	ProviderOrigin string
	// MetadataHost is the host serving the client's Client ID Metadata
	// Document, shown so the user can see who vouches for the client name.
	MetadataHost string
}

func setCommonFormHeaders(h http.Header, csp string) {
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", csp)
	// "same-origin", not "no-referrer": under no-referrer browsers serialize
	// the Origin of a form POST as "null", which breaks the consent origin
	// check. same-origin still sends nothing to cross-origin destinations.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

const (
	errorPageCSP   = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	successPageCSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
)

func consentCSP(providerOrigin string) string {
	formAction := "form-action 'self'"
	if providerOrigin != "" {
		formAction = "form-action 'self' " + providerOrigin
	}
	return "default-src 'none'; style-src 'unsafe-inline'; " + formAction + "; base-uri 'none'; frame-ancestors 'none'"
}

// RenderAuthorizeError writes a 400 HTML error page.
func RenderAuthorizeError(w http.ResponseWriter, message string) {
	setCommonFormHeaders(w.Header(), errorPageCSP)
	w.WriteHeader(http.StatusBadRequest)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Authorization error — vmhq-mcp</title>
  <style>
    body{font-family:system-ui,sans-serif;background:#0f0f0f;color:#e0e0e0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
    .card{background:#1a1a1a;border:1px solid #2a2a2a;border-radius:12px;padding:2rem;width:100%%;max-width:420px}
    h1{margin:0 0 .5rem;font-size:1.25rem;color:#fca5a5}
    p{margin:0;color:#aaa;font-size:.95rem;line-height:1.5}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorization error</h1>
    <p>%s</p>
  </div>
</body>
</html>`, html.EscapeString(message))
}

// RenderAuthorizeConsent writes the 200 HTML consent page showing only client
// name and redirect destination (never server capabilities).
func RenderAuthorizeConsent(w http.ResponseWriter, transaction string, details ConsentDetails) {
	setCommonFormHeaders(w.Header(), consentCSP(details.ProviderOrigin))
	appHTML := ""
	if details.ClientName != "" {
		appHTML = "<p>" + html.EscapeString(details.ClientName) + "</p>"
	}
	dest := html.EscapeString(RedirectTargetLabel(details.RedirectURI))
	destHTML := ""
	if dest != "" {
		destHTML = fmt.Sprintf(`<p class="dest">The sign-in will send an access code to <strong>%s</strong>. Stop here if that is not the app you are connecting.</p>`, dest)
	}
	if details.MetadataHost != "" {
		appHTML += fmt.Sprintf(`<p>Client identity published by <strong>%s</strong>.</p>`, html.EscapeString(details.MetadataHost))
		if isLoopbackRedirect(details.RedirectURI) {
			// A metadata document cannot stop any local app from claiming a
			// localhost redirect, so the user is the last check.
			destHTML += `<p class="dest">This client receives the code on your own computer (localhost). Any app running locally could claim this name; continue only if you just started this connection.</p>`
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Sign in — vmhq-mcp</title>
  <style>
    body{font-family:system-ui,-apple-system,sans-serif;background:#0c0c0c;color:#ededed;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:1.5rem}
    .card{display:flex;flex-direction:column;align-items:center;gap:1.5rem;padding:2rem;width:100%%;max-width:380px;text-align:center}
    h1{margin:0;font-size:1.6rem;font-weight:600;letter-spacing:-.01em}
    p{margin:0;color:#8a8a8a;font-size:.9rem;line-height:1.5}
    .dest{color:#d4a72c;font-size:.85rem}
    .dest strong{color:#ededed;font-weight:600}
    .btn{display:block;width:100%%;box-sizing:border-box;padding:.8rem 1rem;background:#000;color:#fff;border:1px solid #2a2a2a;border-radius:8px;font-size:.95rem;font-weight:500;text-decoration:none;text-align:center;transition:border-color .15s,background .15s}
    .btn:hover{background:#161616;border-color:#3a3a3a}
  </style>
</head>
<body>
  <div class="card">
    <h1>VMHQ</h1>
    %s
    %s
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="transaction" value="%s">
      <button class="btn" type="submit">Approve and sign in with PocketID</button>
    </form>
  </div>
</body>
</html>`, appHTML, destHTML, html.EscapeString(transaction))
}

func isLoopbackRedirect(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && isLoopbackHostname(strings.ToLower(u.Hostname()))
}

// BuildAuthorizationRedirectURL attaches code, optional state, and the RFC 9207
// iss parameter to the canonical redirect URI.
func BuildAuthorizationRedirectURL(redirectURI, code, state, issuer string) (string, error) {
	target := CanonicalRedirectURI(redirectURI)
	u, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	if issuer != "" {
		q.Set("iss", issuer)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// RenderAuthorizeSuccess writes the HTML auto-redirect success page with defense-in-depth URI validation.
func RenderAuthorizeSuccess(w http.ResponseWriter, redirectURL string) {
	if !IsRegistrableRedirectURI(redirectURL) {
		RenderAuthorizeError(w, "The redirect target is not allowed.")
		return
	}
	href := html.EscapeString(redirectURL)
	jsBytes, _ := json.Marshal(redirectURL)
	// Go's json.Marshal already escapes '<', '>', '&', and we also guarantee no raw '<'.
	jsURL := strings.ReplaceAll(string(jsBytes), "<", `\u003c`)

	setCommonFormHeaders(w.Header(), successPageCSP)
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="refresh" content="0;url=%s">
  <title>Authorized — vmhq-mcp</title>
  <style>
    body{font-family:system-ui,sans-serif;background:#0f0f0f;color:#e0e0e0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
    .card{background:#1a1a1a;border:1px solid #2a2a2a;border-radius:12px;padding:2rem;width:100%%;max-width:420px;text-align:center}
    h1{margin:0 0 .5rem;font-size:1.25rem;color:#86efac}
    p{margin:0 0 1.25rem;color:#888;font-size:.9rem;line-height:1.5}
    a{color:#3b82f6;text-decoration:none;font-weight:500}
    a:hover{text-decoration:underline}
  </style>
</head>
<body>
  <div class="card">
    <h1>Connected</h1>
    <p>Authorization succeeded. Returning you to your client…</p>
    <p><a href="%s">Continue to client</a> if you are not redirected automatically.</p>
  </div>
  <script>setTimeout(function(){window.location.replace(%s);},100);</script>
</body>
</html>`, href, href, jsURL)
}
