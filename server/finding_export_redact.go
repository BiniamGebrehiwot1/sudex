package server

import (
	"net/url"
	"regexp"
	"strings"

	"sudex/db"
)

// exportRedacted replaces a credential value in an exported evidence copy.
const exportRedacted = "[REDACTED]"

// exportRedactionNote ships inside every export whose evidence was redacted. It
// must not overclaim: bodies are exported byte for byte, because altering them
// would break the hashes the evidence is bound by.
const exportRedactionNote = "Credential values in HTTP headers and URLs of the traffic evidence were replaced with " +
	exportRedacted + " in this export. The stored evidence is unchanged. Request and response bodies, and the text of " +
	"the findings themselves, are exported as recorded and may still contain secrets."

// Headers whose value is a credential by definition.
var secretHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true, "cookie2": true,
	"set-cookie2": true, "authentication-info": true,
}

// Other credential headers are vendor-specific: match on a whole name segment, so
// X-Api-Key, X-Goog-Api-Key, X-CSRF-Token and X-Auth-Token all match while Keep-Alive,
// Sec-WebSocket-Key and Content-Type do not.
var secretHeaderName = regexp.MustCompile(`(?i)(^|[-_])(api[-_]?key|access[-_]?key|app[-_]?key|apikey|token|secret|password|passwd|session([-_]?id)?|sid|jwt|credential|credentials|signature|auth)([-_]|$)`)

// Query parameters that carry a credential. Deliberately narrow: a parameter name
// such as "key", "password" or "id" is as often the thing being tested, and blanking
// it would destroy the evidence the export exists to show.
const secretParamNames = `(?:access|refresh|id|auth|session|bearer|csrf|api)[-_]?token|token|jwt|api[-_]?key|client[-_]?secret|x-amz-signature|x-amz-security-token|x-amz-credential|jsessionid|phpsessid`

var (
	secretQueryParam = regexp.MustCompile(`(?i)([?&#]|^)(` + secretParamNames + `)=[^&#;\s]*`)
	secretPathParam  = regexp.MustCompile(`(?i)(;)(` + secretParamNames + `)=[^?&#;/\s]*`) // /page;jsessionid=…?x=1
)

var urlUserinfo = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/?#\s@]+@`)

// redactExportURL hides credentials in a URL: userinfo and known token parameters.
func redactExportURL(raw string) string {
	raw = urlUserinfo.ReplaceAllString(raw, "${1}"+exportRedacted+"@")
	raw = secretPathParam.ReplaceAllString(raw, "${1}${2}="+exportRedacted)
	return secretQueryParam.ReplaceAllString(raw, "${1}${2}="+exportRedacted)
}

// redactHTTPHead hides credential values in a raw request or response head. Line
// structure and header names are preserved, so the reader still sees which
// credentials the exchange carried. A folded continuation of a redacted header is
// dropped along with the value it continues.
func redactHTTPHead(head string) string {
	if head == "" {
		return head
	}
	lines := strings.Split(head, "\n")
	out := lines[:0]
	hidden := false
	for i, line := range lines {
		text, eol := strings.TrimSuffix(line, "\r"), ""
		if text != line {
			eol = "\r"
		}
		if i == 0 && isHTTPStartLine(text) {
			out = append(out, redactExportURL(text)+eol)
			continue
		}
		if strings.HasPrefix(text, " ") || strings.HasPrefix(text, "\t") {
			if hidden {
				continue
			}
			out = append(out, redactExportURL(text)+eol)
			continue
		}
		name, value, ok := strings.Cut(text, ":")
		hidden = ok && isSecretHeader(name)
		switch {
		case hidden:
			text = name + ": " + redactHeaderValue(name, strings.TrimSpace(value))
		case ok:
			// Location, Referer, Link and friends repeat URLs with tokens in them.
			text = name + ":" + redactExportURL(value)
		}
		out = append(out, text+eol)
	}
	return strings.Join(out, "\n")
}

func isHTTPStartLine(line string) bool {
	return strings.HasPrefix(line, "HTTP/") || strings.Contains(line, " HTTP/")
}

func isSecretHeader(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "sec-websocket-key", "sec-websocket-accept", "public-key-pins", "www-authenticate", "proxy-authenticate",
		"access-control-allow-headers", "access-control-expose-headers", "access-control-request-headers":
		return false
	}
	return secretHeaders[name] || secretHeaderName.MatchString(name)
}

// redactHeaderValue keeps what a reader needs to understand the exchange (the auth
// scheme, cookie names and their attributes) and hides the rest.
func redactHeaderValue(name, value string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization":
		if scheme, rest, ok := strings.Cut(value, " "); ok && strings.TrimSpace(rest) != "" && authScheme.MatchString(scheme) {
			return scheme + " " + exportRedacted
		}
	case "cookie":
		pairs := strings.Split(value, ";")
		for i, pair := range pairs {
			pairs[i] = redactCookiePair(pair)
		}
		return strings.Join(pairs, ";")
	case "set-cookie":
		pair, attrs, ok := strings.Cut(value, ";")
		if pair = redactCookiePair(pair); ok {
			return pair + ";" + attrs
		}
		return pair
	}
	return exportRedacted
}

var authScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,31}$`)

func redactCookiePair(pair string) string {
	name, _, ok := strings.Cut(pair, "=")
	if !ok {
		return exportRedacted
	}
	return name + "=" + exportRedacted
}

// redactFindingsForExport hides credentials in the traffic evidence attached to
// findings freshly loaded for one export. Only these in-memory copies change.
func redactFindingsForExport(findings []*db.DBFinding) {
	for _, f := range findings {
		for i := range f.TrafficBindings {
			snap := &f.TrafficBindings[i].Snapshot
			snap.URL = redactExportURL(snap.URL)
			snap.ReqHead = redactHTTPHead(snap.ReqHead)
			snap.RespHead = redactHTTPHead(snap.RespHead)
		}
	}
}

// exportIncludesSecrets reads the export's explicit opt-out. Anything but a clear
// yes keeps the redaction.
func exportIncludesSecrets(q url.Values) bool { return q.Get("include_secrets") == "1" }
