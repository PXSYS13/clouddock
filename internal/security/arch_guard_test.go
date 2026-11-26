package security

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const (
	pkgSSH  = "golang.org/x/crypto/ssh"
	pkgHTTP = "net/http"
	pkgNet  = "net"
	pkgTLS  = "crypto/tls"
	pkgFTP  = "github.com/jlaffaye/ftp"

	netGuardRelPath = "internal/security/netguard.go"
)

var bannedHTTPIdents = map[string]struct{}{
	"DefaultClient":    {},
	"DefaultTransport": {},
	"Get":              {},
	"Post":             {},
	"PostForm":         {},
	"Head":             {},
}

var bannedNetIdents = map[string]struct{}{
	"Dial":        {},
	"DialTimeout": {},
}

var bannedTLSIdents = map[string]struct{}{
	"Dial":           {},
	"DialWithDialer": {},
}

type archViolation struct {
	File   string
	Line   int
	Column int
	Reason string
}

func (v archViolation) String() string {
	return fmt.Sprintf("%s:%d:%d: %s", v.File, v.Line, v.Column, v.Reason)
}

// TestArchitectureSecurityGuard walks every non-test Go file under internal/ and cmd/
// and fails if any file references banned network, HTTP, TLS, SSH, or FTP APIs that
// would bypass NetGuard or weaken transport security.
func TestArchitectureSecurityGuard(t *testing.T) {
	t.Parallel()

	repoRoot := findRepoRoot(t)
	roots := []string{"internal", "cmd"}

	fset := token.NewFileSet()
	scannedFiles := 0
	var violations []archViolation

	for _, dir := range roots {
		absDir := filepath.Join(repoRoot, dir)
		info, err := os.Stat(absDir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("stat %s: %v", absDir, err)
		}
		if !info.IsDir() {
			continue
		}

		walkErr := filepath.WalkDir(absDir, func(filePath string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}

			rel, err := filepath.Rel(repoRoot, filePath)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(rel)

			file, err := parser.ParseFile(fset, filePath, nil, 0)
			if err != nil {
				return fmt.Errorf("parse %s: %w", relSlash, err)
			}

			scannedFiles++
			violations = append(violations, inspectFileSecurityAST(fset, relSlash, file)...)
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", dir, walkErr)
		}
	}

	if scannedFiles == 0 {
		t.Fatal("architecture security guard scanned 0 Go files")
	}
	t.Logf("scanned %d non-test Go files across internal/ and cmd/", scannedFiles)

	for _, v := range violations {
		t.Errorf("forbidden API reference: %s", v.String())
	}
}

func TestArchitectureSecurityGuardDetectsViolations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		relPath   string
		src       string
		wantCount int
		wantSub   string
	}{
		{
			name:    "ssh.InsecureIgnoreHostKey direct",
			relPath: "internal/provider/sftp/bad.go",
			src: `package sftp
import "golang.org/x/crypto/ssh"
var cb = ssh.InsecureIgnoreHostKey()
`,
			wantCount: 1,
			wantSub:   "ssh.InsecureIgnoreHostKey",
		},
		{
			name:    "ssh.InsecureIgnoreHostKey aliased",
			relPath: "internal/provider/sftp/bad_alias.go",
			src: `package sftp
import xssh "golang.org/x/crypto/ssh"
var cb = xssh.InsecureIgnoreHostKey
`,
			wantCount: 1,
			wantSub:   "ssh.InsecureIgnoreHostKey",
		},
		{
			name:    "http defaults and package helpers",
			relPath: "internal/provider/webdav/bad.go",
			src: `package webdav
import "net/http"
func f() {
	_ = http.DefaultClient
	_ = http.DefaultTransport
	_, _ = http.Get("https://example.com")
	_, _ = http.Post("https://example.com", "text/plain", nil)
	_, _ = http.PostForm("https://example.com", nil)
	_, _ = http.Head("https://example.com")
}
`,
			wantCount: 6,
			wantSub:   "net/http",
		},
		{
			name:    "http aliased helper",
			relPath: "cmd/clouddock/bad.go",
			src: `package main
import nethttp "net/http"
func f() { _, _ = nethttp.Get("https://example.com") }
`,
			wantCount: 1,
			wantSub:   "http.Get",
		},
		{
			name:    "net and tls direct dial outside netguard",
			relPath: "internal/provider/s3/bad.go",
			src: `package s3
import (
	"crypto/tls"
	"net"
	"time"
)
func f() {
	_, _ = net.Dial("tcp", "example.com:443")
	_, _ = net.DialTimeout("tcp", "example.com:443", time.Second)
	_, _ = tls.Dial("tcp", "example.com:443", nil)
	_, _ = tls.DialWithDialer(nil, "tcp", "example.com:443", nil)
}
`,
			wantCount: 4,
			wantSub:   "NetGuard",
		},
		{
			name:    "net and tls dial allowed inside netguard.go",
			relPath: netGuardRelPath,
			src: `package security
import (
	"crypto/tls"
	"net"
	"time"
)
func f() {
	_, _ = net.Dial("tcp", "example.com:443")
	_, _ = net.DialTimeout("tcp", "example.com:443", time.Second)
	_, _ = tls.Dial("tcp", "example.com:443", nil)
	_, _ = tls.DialWithDialer(nil, "tcp", "example.com:443", nil)
}
`,
			wantCount: 0,
		},
		{
			name:    "ftp.DialWithTrustPasvIP(true) rejected",
			relPath: "internal/provider/ftp/bad.go",
			src: `package ftp
import jftp "github.com/jlaffaye/ftp"
func f() { _ = jftp.DialWithTrustPasvIP(true) }
`,
			wantCount: 1,
			wantSub:   "DialWithTrustPasvIP",
		},
		{
			name:    "ftp.DialWithTrustPasvIP(variable) rejected",
			relPath: "internal/provider/ftp/bad_var.go",
			src: `package ftp
import "github.com/jlaffaye/ftp"
func f(allow bool) { _ = ftp.DialWithTrustPasvIP(allow) }
`,
			wantCount: 1,
			wantSub:   "DialWithTrustPasvIP",
		},
		{
			name:    "ftp.DialWithTrustPasvIP(false) allowed",
			relPath: "internal/provider/ftp/good.go",
			src: `package ftp
import jftp "github.com/jlaffaye/ftp"
func f() { _ = jftp.DialWithTrustPasvIP(false) }
`,
			wantCount: 0,
		},
		{
			name:    "dot import banned reference caught",
			relPath: "internal/provider/bad_dot.go",
			src: `package provider
import . "net/http"
func f() { _ = DefaultClient }
`,
			wantCount: 1,
			wantSub:   "http.DefaultClient",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, tt.relPath, tt.src, 0)
			if err != nil {
				t.Fatalf("parse snippet: %v", err)
			}

			got := inspectFileSecurityAST(fset, tt.relPath, file)
			if len(got) != tt.wantCount {
				t.Fatalf("got %d violations %v, want %d", len(got), got, tt.wantCount)
			}
			if tt.wantSub != "" && len(got) > 0 && !strings.Contains(got[0].Reason, tt.wantSub) {
				t.Errorf("violation reason %q does not contain %q", got[0].Reason, tt.wantSub)
			}
		})
	}
}

func findRepoRoot(t *testing.T) string {
	t.Helper()

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}

	dir := filepath.Dir(thisFile)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate go.mod starting from %s", thisFile)
		}
		dir = parent
	}
}

func inspectFileSecurityAST(fset *token.FileSet, relPath string, file *ast.File) []archViolation {
	aliasToPkg := make(map[string]string, len(file.Imports))
	dotPkgs := make(map[string]bool)

	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if imp.Name != nil {
			switch imp.Name.Name {
			case "_":
				continue
			case ".":
				dotPkgs[importPath] = true
			default:
				aliasToPkg[imp.Name.Name] = importPath
			}
			continue
		}
		aliasToPkg[path.Base(importPath)] = importPath
	}

	allowDirectDial := relPath == netGuardRelPath

	// Track call.Fun nodes already checked as FTP DialWithTrustPasvIP calls so
	// bare function-value references are also flagged without double-reporting.
	checkedFTPFunNodes := make(map[ast.Expr]bool)
	var violations []archViolation

	addViolation := func(pos token.Pos, reason string) {
		p := fset.Position(pos)
		violations = append(violations, archViolation{
			File:   relPath,
			Line:   p.Line,
			Column: p.Column,
			Reason: reason,
		})
	}

	resolveSymbol := func(expr ast.Expr) (pkgPath, symbol string, ok bool) {
		switch e := expr.(type) {
		case *ast.SelectorExpr:
			id, isIdent := e.X.(*ast.Ident)
			if !isIdent {
				return "", "", false
			}
			pkg, found := aliasToPkg[id.Name]
			if !found {
				return "", "", false
			}
			return pkg, e.Sel.Name, true
		case *ast.Ident:
			for _, candidate := range []string{pkgSSH, pkgHTTP, pkgNet, pkgTLS, pkgFTP} {
				if dotPkgs[candidate] {
					if isWatchedSymbol(candidate, e.Name) {
						return candidate, e.Name, true
					}
				}
			}
		}
		return "", "", false
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			pkgPath, sym, ok := resolveSymbol(node.Fun)
			if ok && pkgPath == pkgFTP && sym == "DialWithTrustPasvIP" {
				checkedFTPFunNodes[node.Fun] = true
				if !isLiteralFalseArg(node.Args) {
					addViolation(node.Pos(), "ftp.DialWithTrustPasvIP must always be called with literal false")
				}
			}

		case *ast.SelectorExpr:
			if checkedFTPFunNodes[node] {
				return true
			}
			pkgPath, sym, ok := resolveSymbol(node)
			if !ok {
				return true
			}
			if reason := checkBannedSymbol(pkgPath, sym, allowDirectDial); reason != "" {
				addViolation(node.Pos(), reason)
			}

		case *ast.Ident:
			if checkedFTPFunNodes[node] {
				return true
			}
			pkgPath, sym, ok := resolveSymbol(node)
			if !ok {
				return true
			}
			if reason := checkBannedSymbol(pkgPath, sym, allowDirectDial); reason != "" {
				addViolation(node.Pos(), reason)
			}
		}
		return true
	})

	return violations
}

func isWatchedSymbol(pkgPath, sym string) bool {
	switch pkgPath {
	case pkgSSH:
		return sym == "InsecureIgnoreHostKey"
	case pkgHTTP:
		_, ok := bannedHTTPIdents[sym]
		return ok
	case pkgNet:
		_, ok := bannedNetIdents[sym]
		return ok
	case pkgTLS:
		_, ok := bannedTLSIdents[sym]
		return ok
	case pkgFTP:
		return sym == "DialWithTrustPasvIP"
	default:
		return false
	}
}

func checkBannedSymbol(pkgPath, sym string, allowDirectDial bool) string {
	switch pkgPath {
	case pkgSSH:
		if sym == "InsecureIgnoreHostKey" {
			return "ssh.InsecureIgnoreHostKey is forbidden; use pinned SHA-256 host key verification"
		}
	case pkgHTTP:
		if _, banned := bannedHTTPIdents[sym]; banned {
			return fmt.Sprintf("net/http http.%s is forbidden; route HTTP calls through NetGuard.HTTPClient", sym)
		}
	case pkgNet:
		if _, banned := bannedNetIdents[sym]; banned && !allowDirectDial {
			return fmt.Sprintf("net.%s is forbidden outside %s; dial through NetGuard", sym, netGuardRelPath)
		}
	case pkgTLS:
		if _, banned := bannedTLSIdents[sym]; banned && !allowDirectDial {
			return fmt.Sprintf("tls.%s is forbidden outside %s; dial through NetGuard", sym, netGuardRelPath)
		}
	case pkgFTP:
		if sym == "DialWithTrustPasvIP" {
			return "ftp.DialWithTrustPasvIP must be called directly as DialWithTrustPasvIP(false)"
		}
	}
	return ""
}

func isLiteralFalseArg(args []ast.Expr) bool {
	if len(args) != 1 {
		return false
	}
	id, ok := args[0].(*ast.Ident)
	return ok && id.Name == "false"
}
