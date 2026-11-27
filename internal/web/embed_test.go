package web_test

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/PXSYS13/clouddock/internal/web"
)

func TestHandlerServesIndexWithBootTokenAndNoStore(t *testing.T) {
	const token = "tok-9f8e7d6c5b4a3210"
	h := web.NewHandler(token)

	for _, target := range []string{"/", "/index.html"} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", target, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("GET %s: Cache-Control = %q, want %q", target, cc, "no-store")
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("GET %s: Content-Type = %q, want text/html", target, ct)
		}
		if xcto := rec.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
			t.Errorf("GET %s: X-Content-Type-Options = %q, want nosniff", target, xcto)
		}

		body := rec.Body.String()
		if strings.Contains(body, web.TokenPlaceholder) {
			t.Errorf("GET %s: response still contains raw placeholder %q", target, web.TokenPlaceholder)
		}
		wantMeta := `<meta name="clouddock-token" content="` + token + `">`
		if !strings.Contains(body, wantMeta) {
			t.Errorf("GET %s: missing substituted token meta %q", target, wantMeta)
		}
	}
}

func TestHandlerEscapesBootTokenHTML(t *testing.T) {
	h := web.NewHandler(`tok"><script>alert(1)</script>`)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatalf("unescaped HTML injected via bootToken")
	}
}

func TestHandlerServesStaticAssetsAndMIME(t *testing.T) {
	h := web.NewHandler("test-token")

	assets := []struct {
		path       string
		wantPrefix string
	}{
		{"/favicon.svg", "image/svg+xml"},
		{"/donate-qr.png", "image/png"},
		{"/supporters.json", "application/json"},
		{"/css/app.css", "text/css"},
		{"/js/api.js", "text/javascript"},
		{"/js/ui.js", "text/javascript"},
		{"/js/support_nudge.js", "text/javascript"},
		{"/js/app.js", "text/javascript"},
		{"/js/views/dashboard.js", "text/javascript"},
		{"/js/views/pinned.js", "text/javascript"},
		{"/js/views/storages.js", "text/javascript"},
		{"/js/views/search.js", "text/javascript"},
		{"/js/views/jobs.js", "text/javascript"},
		{"/js/views/diff.js", "text/javascript"},
		{"/js/views/dedup.js", "text/javascript"},
		{"/js/views/security.js", "text/javascript"},
		{"/js/views/support.js", "text/javascript"},
	}

	for _, tc := range assets {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: status = %d, want 200", tc.path, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.wantPrefix) {
			t.Errorf("GET %s: Content-Type = %q, want prefix %q", tc.path, ct, tc.wantPrefix)
		}
		if xcto := rec.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
			t.Errorf("GET %s: X-Content-Type-Options = %q, want nosniff", tc.path, xcto)
		}
		if rec.Body.Len() == 0 {
			t.Errorf("GET %s: empty body", tc.path)
		}
	}
}

func TestHandlerHeadAndMethodAndNotFoundGuard(t *testing.T) {
	h := web.NewHandler("tok-head")

	headReq := httptest.NewRequest(http.MethodHead, "/", nil)
	headRec := httptest.NewRecorder()
	h.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Errorf("HEAD /: code=%d bodyLen=%d, want 200 and empty body", headRec.Code, headRec.Body.Len())
	}

	headAssetReq := httptest.NewRequest(http.MethodHead, "/js/app.js", nil)
	headAssetRec := httptest.NewRecorder()
	h.ServeHTTP(headAssetRec, headAssetReq)
	if headAssetRec.Code != http.StatusOK || headAssetRec.Body.Len() != 0 {
		t.Errorf("HEAD /js/app.js: code=%d bodyLen=%d, want 200 and empty body", headAssetRec.Code, headAssetRec.Body.Len())
	}

	postReq := httptest.NewRequest(http.MethodPost, "/", nil)
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /: status = %d, want 405", postRec.Code)
	}
	if allow := postRec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("POST /: Allow = %q, want %q", allow, "GET, HEAD")
	}

	for _, missing := range []string{"/does-not-exist.js", "/js", "/js/", "/css/", "/../embed.go", "/%2e%2e/embed.go"} {
		req := httptest.NewRequest(http.MethodGet, missing, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: status = %d, want 404", missing, rec.Code)
		}
	}
}

func TestStaticSecurityAndCSPAudit(t *testing.T) {
	sub := web.StaticFS()

	reHTTPURL := regexp.MustCompile(`https?://[^\s"'` + "`" + `<>)]+`)
	reHTMLInlineHandler := regexp.MustCompile(`(?i)\bon[a-z]+\s*=`)
	reJSInlineHandler := regexp.MustCompile(`(?i)(\b(onclick|ondblclick|onerror|onload|onchange|onsubmit|oninput|onfocus|onblur|onkeydown|onkeyup|onkeypress|onmouseover|onmousedown|onmouseup)\s*=|setAttribute\s*\(\s*['"]on)`)
	reInlineStyleAttr := regexp.MustCompile(`(?i)\bstyle\s*=`)
	reScriptTag := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	reForbiddenDOM := regexp.MustCompile(`\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new\s+Function)\b`)
	reSetStyleAttr := regexp.MustCompile(`setAttribute\s*\(\s*['"]style['"]`)
	reDotStyle := regexp.MustCompile(`\.style\.`)

	fileCount := 0
	err := fs.WalkDir(sub, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		fileCount++

		raw, err := fs.ReadFile(sub, rel)
		if err != nil {
			t.Fatalf("read embedded %s: %v", rel, err)
		}
		text := string(raw)
		ext := strings.ToLower(filepath.Ext(rel))

		// 1. ZERO external CDN / resource URLs.
		// Only W3C SVG XML namespace (.svg / ui.js) and explicitly vetted user-clicked
		// author support links inside js/support_nudge.js are allowed (never fetched automatically).
		allowedSupportLinks := map[string]bool{
			"https://dalink.to/davronsvv":                                              true,
			"https://t.me/davronsv":                                                    true,
			"https://www.youtube.com/@davronsv":                                        true,
			"https://github.com/PXSYS13/clouddock":                                     true,
			"https://github.com/PXSYS13/clouddock/issues/new/choose":                   true,
			"https://github.com/PXSYS13/clouddock/issues/new?template=test-report.yml": true,
			"https://github.com/PXSYS13/yadisk_backup":                                 true,
			"https://github.com/PXSYS13/icloud_backup":                                 true,
			"https://github.com/PXSYS13/vk_backup":                                     true,
		}
		for _, match := range reHTTPURL.FindAllString(text, -1) {
			if match == "http://www.w3.org/2000/svg" && (ext == ".svg" || rel == "js/ui.js") {
				continue
			}
			if rel == "js/support_nudge.js" && allowedSupportLinks[match] {
				continue
			}
			t.Errorf("%s: forbidden external http(s) URL found: %q", rel, match)
		}

		// 2. ZERO unsafe HTML sinks or dynamic code evaluation.
		if m := reForbiddenDOM.FindString(text); m != "" {
			t.Errorf("%s: forbidden unsafe DOM/JS API found: %q", rel, m)
		}

		// 3. ZERO inline event handler attributes (onclick=, onerror=, etc.).
		if ext == ".html" || ext == ".svg" {
			if m := reHTMLInlineHandler.FindString(text); m != "" {
				t.Errorf("%s: forbidden inline HTML event handler found: %q", rel, m)
			}
		} else if ext == ".js" {
			if m := reJSInlineHandler.FindString(text); m != "" {
				t.Errorf("%s: forbidden inline DOM event handler found: %q", rel, m)
			}
		}

		// 4. ZERO inline style="..." attributes and ZERO JS style mutations (strict style-src 'self').
		if ext == ".html" || ext == ".js" || ext == ".svg" {
			if m := reInlineStyleAttr.FindString(text); m != "" {
				t.Errorf("%s: forbidden inline style attribute found: %q", rel, m)
			}
		}
		if ext == ".js" {
			if m := reSetStyleAttr.FindString(text); m != "" {
				t.Errorf("%s: forbidden setAttribute('style', ...) found: %q", rel, m)
			}
			if m := reDotStyle.FindString(text); m != "" {
				t.Errorf("%s: forbidden .style.* inline mutation found: %q", rel, m)
			}
		}

		// 5. ZERO inline <script> tags in HTML; only local src="/..." module scripts allowed.
		if ext == ".html" {
			matches := reScriptTag.FindAllStringSubmatch(text, -1)
			for _, m := range matches {
				attrs := m[1]
				inner := strings.TrimSpace(m[2])
				if inner != "" {
					t.Errorf("%s: inline <script> body is forbidden under strict CSP: %q", rel, inner)
				}
				if !strings.Contains(attrs, `src="/`) {
					t.Errorf("%s: <script> tag must load local asset via src=\"/...\", got: %q", rel, attrs)
				}
			}
			if strings.Contains(strings.ToLower(text), "<style") {
				t.Errorf("%s: inline <style> tag is forbidden under strict CSP", rel)
			}
		}

		// 6. ZERO @import external rules in CSS.
		if ext == ".css" && strings.Contains(strings.ToLower(text), "@import") {
			t.Errorf("%s: CSS @import is forbidden (zero external resources)", rel)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir static: %v", err)
	}
	if fileCount < 13 {
		t.Errorf("expected at least 13 embedded static files, got %d", fileCount)
	}
}

func TestAPIClientIncludesRequiredCSRFAndTokenHeaders(t *testing.T) {
	raw, err := fs.ReadFile(web.StaticFS(), "js/api.js")
	if err != nil {
		t.Fatalf("read js/api.js: %v", err)
	}
	src := string(raw)
	for _, needle := range []string{
		`meta[name="clouddock-token"]`,
		`X-CloudDock-Token`,
		`X-CloudDock-UI`,
		`Content-Type`,
		`application/json`,
	} {
		if !strings.Contains(src, needle) {
			t.Errorf("js/api.js missing required token/CSRF contract element %q", needle)
		}
	}
}
