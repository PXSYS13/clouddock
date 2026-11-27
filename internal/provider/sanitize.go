package provider

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

var inlineURLQueryRE = regexp.MustCompile(`(https?://[^\s"'<>?#]+)\?[^\s"'<>#]+`)

// SanitizeURLError clones any *url.Error in err and strips query strings, fragments,
// and userinfo from its URL so secret parameters (e.g. Azure SAS sig=, MEGA sid=)
// never leak into SQLite, API responses, logs, or SSE events, while preserving Unwrap().
func SanitizeURLError(err error) error {
	clean, _ := sanitizeURLError(err)
	return clean
}

func sanitizeURLError(err error) (error, bool) {
	if err == nil {
		return nil, false
	}
	var ue *url.Error
	if !errors.As(err, &ue) || ue == nil {
		return err, false
	}
	sanitizedURL := ScrubURLString(ue.URL)
	sanitizedInner, innerChanged := sanitizeURLError(ue.Err)
	if sanitizedURL == ue.URL && !innerChanged {
		return err, false
	}
	return &url.Error{
		Op:  ue.Op,
		URL: sanitizedURL,
		Err: sanitizedInner,
	}, true
}

// ScrubURLString removes credentials, query strings, and fragments from a single URL.
func ScrubURLString(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return raw
	}
	u, err := url.Parse(s)
	if err != nil {
		if qIdx := strings.IndexAny(raw, "?#"); qIdx >= 0 {
			return raw[:qIdx] + "?[REDACTED]"
		}
		return raw
	}
	changed := false
	if u.User != nil {
		u.User = nil
		changed = true
	}
	if u.RawQuery != "" {
		u.RawQuery = ""
		changed = true
	}
	if u.Fragment != "" {
		u.Fragment = ""
		changed = true
	}
	if !changed {
		return raw
	}
	return u.String()
}

// ScrubErrorMessage strips query parameters from any embedded HTTP/HTTPS URLs in an error string
// before persisting to SQLite or surfacing over HTTP/SSE.
func ScrubErrorMessage(msg string) string {
	if msg == "" || !strings.Contains(msg, "://") {
		return msg
	}
	return inlineURLQueryRE.ReplaceAllString(msg, "$1")
}
