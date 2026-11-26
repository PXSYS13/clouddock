package web

import (
	"bytes"
	"embed"
	"html"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

// TokenPlaceholder is replaced inside static/index.html with the per-boot CSRF token.
const TokenPlaceholder = "__CLOUDDOCK_TOKEN__"

//go:embed all:static
var staticFS embed.FS

// StaticFS returns the embedded static filesystem rooted at static/.
func StaticFS() fs.FS {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic("web: static subdir missing from embed.FS: " + err.Error())
	}
	return sub
}

// NewHandler serves the embedded CloudDock Russian WebUI with per-boot token injection
// and strict content types safe under X-Content-Type-Options: nosniff on all platforms.
func NewHandler(bootToken string) http.Handler {
	sub := StaticFS()

	rawIndex, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		panic("web: static/index.html missing from embed.FS: " + err.Error())
	}
	escapedToken := html.EscapeString(bootToken)
	renderedIndex := bytes.ReplaceAll(rawIndex, []byte(TokenPlaceholder), []byte(escapedToken))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		cleanPath := path.Clean("/" + r.URL.Path)
		if cleanPath == "/" || cleanPath == "/index.html" {
			serveIndex(w, r, renderedIndex)
			return
		}

		relPath := strings.TrimPrefix(cleanPath, "/")
		if relPath == "" || strings.Contains(relPath, "..") {
			http.NotFound(w, r)
			return
		}

		f, err := sub.Open(relPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()

		info, err := f.Stat()
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}

		data, err := io.ReadAll(f)
		if err != nil {
			http.Error(w, "failed to read static asset", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", contentTypeForPath(relPath))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(data)
	})
}

func serveIndex(w http.ResponseWriter, r *http.Request, body []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func contentTypeForPath(relPath string) string {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json; charset=utf-8"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	default:
		if ct := mime.TypeByExtension(path.Ext(relPath)); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}
