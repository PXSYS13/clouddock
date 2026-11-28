package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PXSYS13/clouddock/internal/config"
)

// cliDirs returns fresh --data-dir/--log-dir flags rooted in a per-test temp dir.
func cliDirs(t *testing.T) []string {
	t.Helper()
	root := t.TempDir()
	return []string{"--data-dir", filepath.Join(root, "data"), "--log-dir", filepath.Join(root, "logs")}
}

// blockedDataDir returns flags whose --data-dir is a regular file, so app initialization fails.
func blockedDataDir(t *testing.T) []string {
	t.Helper()
	root := t.TempDir()
	file := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"--data-dir", file, "--log-dir", filepath.Join(root, "logs")}
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errBuf bytes.Buffer
	code = run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func joinArgs(parts ...[]string) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestCLI_UsageAndFlagErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{name: "version subcommand", args: []string{"version"}, wantCode: 0},
		{name: "serve help", args: []string{"serve", "-h"}, wantCode: 0},
		{name: "serve bad flag", args: []string{"serve", "--no-such-flag"}, wantCode: 2},
		{name: "serve extra args", args: []string{"serve", "extra"}, wantCode: 2, wantErr: "unexpected arguments"},
		{name: "serve zero workers", args: []string{"--workers", "0"}, wantCode: 2, wantErr: "--workers must be >= 1"},
		{name: "serve negative bwlimit", args: []string{"--bwlimit", "-1"}, wantCode: 2, wantErr: "--bwlimit must be >= 0"},
		{name: "serve tls cert only", args: []string{"--tls-cert", "cert.pem"}, wantCode: 2, wantErr: "--tls-cert and --tls-key"},
		{name: "serve tls key only", args: []string{"--tls-key", "key.pem"}, wantCode: 2, wantErr: "--tls-cert and --tls-key"},
		{name: "providers help", args: []string{"providers", "-h"}, wantCode: 0},
		{name: "providers bad flag", args: []string{"providers", "--bogus"}, wantCode: 2},
		{name: "doctor help", args: []string{"doctor", "-h"}, wantCode: 0},
		{name: "doctor bad flag", args: []string{"doctor", "--bogus"}, wantCode: 2},
		{name: "ls help", args: []string{"ls", "-h"}, wantCode: 0},
		{name: "ls bad flag", args: []string{"ls", "--bogus"}, wantCode: 2},
		{name: "ls no endpoint", args: []string{"ls"}, wantCode: 2, wantErr: "usage: clouddock ls"},
		{name: "ls too many args", args: []string{"ls", "a", "b", "c"}, wantCode: 2, wantErr: "usage: clouddock ls"},
		{name: "sync help", args: []string{"sync", "-h"}, wantCode: 0},
		{name: "sync bad flag", args: []string{"sync", "--bogus"}, wantCode: 2},
		{name: "sync no job", args: []string{"sync"}, wantCode: 2, wantErr: "usage: clouddock sync"},
		{name: "dedup help", args: []string{"dedup", "-h"}, wantCode: 0},
		{name: "dedup bad flag", args: []string{"dedup", "--bogus"}, wantCode: 2},
		{name: "search help", args: []string{"search", "-h"}, wantCode: 0},
		{name: "search bad flag", args: []string{"search", "--bogus"}, wantCode: 2},
		{name: "search two queries", args: []string{"search", "a", "b"}, wantCode: 2, wantErr: "usage: clouddock search"},
		{name: "search bad order", args: []string{"search", "--order", "sideways"}, wantCode: 2, wantErr: "invalid --order"},
		{name: "versions no sub", args: []string{"versions"}, wantCode: 2, wantErr: "usage: clouddock versions"},
		{name: "versions flag first", args: []string{"versions", "--prefix", "x"}, wantCode: 2, wantErr: "usage: clouddock versions"},
		{name: "versions unknown sub", args: []string{"versions", "explode"}, wantCode: 2, wantErr: "unknown versions subcommand"},
		{name: "versions list help", args: []string{"versions", "list", "-h"}, wantCode: 0},
		{name: "versions list bad flag", args: []string{"versions", "list", "--bogus"}, wantCode: 2},
		{name: "versions list no ep", args: []string{"versions", "list"}, wantCode: 2, wantErr: "usage: clouddock versions list"},
		{name: "versions restore help", args: []string{"versions", "restore", "-h"}, wantCode: 0},
		{name: "versions restore bad flag", args: []string{"versions", "restore", "--bogus"}, wantCode: 2},
		{name: "versions restore no version", args: []string{"versions", "restore", "ep-1"}, wantCode: 2, wantErr: "usage: clouddock versions restore"},
		{name: "versions prune help", args: []string{"versions", "prune", "-h"}, wantCode: 0},
		{name: "versions prune bad flag", args: []string{"versions", "prune", "--bogus"}, wantCode: 2},
		{name: "versions prune no ep", args: []string{"versions", "prune"}, wantCode: 2, wantErr: "usage: clouddock versions prune"},
		{name: "config no sub", args: []string{"config"}, wantCode: 2, wantErr: "usage: clouddock config"},
		{name: "config flag first", args: []string{"config", "--out", "x"}, wantCode: 2, wantErr: "usage: clouddock config"},
		{name: "config unknown sub", args: []string{"config", "explode"}, wantCode: 2, wantErr: "unknown config subcommand"},
		{name: "config export help", args: []string{"config", "export", "-h"}, wantCode: 0},
		{name: "config export bad flag", args: []string{"config", "export", "--bogus"}, wantCode: 2},
		{name: "config export no out", args: []string{"config", "export"}, wantCode: 2, wantErr: "usage: clouddock config export"},
		{name: "config import help", args: []string{"config", "import", "-h"}, wantCode: 0},
		{name: "config import bad flag", args: []string{"config", "import", "--bogus"}, wantCode: 2},
		{name: "config import no in", args: []string{"config", "import"}, wantCode: 2, wantErr: "usage: clouddock config import"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, _, stderr := runCLI(tc.args...)
			if code != tc.wantCode {
				t.Fatalf("run(%v) exit=%d, want %d (stderr=%q)", tc.args, code, tc.wantCode, stderr)
			}
			if tc.wantErr != "" && !strings.Contains(stderr, tc.wantErr) {
				t.Fatalf("run(%v) stderr=%q, want it to contain %q", tc.args, stderr, tc.wantErr)
			}
		})
	}
}

func TestCLI_InitFailureWhenDataDirIsAFile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args func(dirs []string) []string
	}{
		{name: "doctor", args: func(d []string) []string { return joinArgs([]string{"doctor"}, d) }},
		{name: "ls", args: func(d []string) []string { return joinArgs([]string{"ls"}, d, []string{"ep-1"}) }},
		{name: "sync", args: func(d []string) []string { return joinArgs([]string{"sync"}, d, []string{"job-1"}) }},
		{name: "dedup", args: func(d []string) []string { return joinArgs([]string{"dedup"}, d) }},
		{name: "search", args: func(d []string) []string { return joinArgs([]string{"search"}, d, []string{"q"}) }},
		{name: "versions list", args: func(d []string) []string { return joinArgs([]string{"versions", "list"}, d, []string{"ep-1"}) }},
		{name: "versions restore", args: func(d []string) []string {
			return joinArgs([]string{"versions", "restore"}, d, []string{"--version", ".clouddock_versions/x", "ep-1"})
		}},
		{name: "versions prune", args: func(d []string) []string { return joinArgs([]string{"versions", "prune"}, d, []string{"ep-1"}) }},
		{name: "serve", args: func(d []string) []string { return joinArgs([]string{"serve", "--no-browser"}, d) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			args := tc.args(blockedDataDir(t))
			if code, _, stderr := runCLI(args...); code != 1 {
				t.Fatalf("run(%v) exit=%d, want 1 (stderr=%q)", args, code, stderr)
			}
		})
	}
}

func TestCLI_CommandsReportMissingResources(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    func(dirs []string) []string
		wantErr string
	}{
		{name: "ls missing endpoint", args: func(d []string) []string { return joinArgs([]string{"ls"}, d, []string{"ep-missing", "sub"}) }, wantErr: "browse ep-missing"},
		{name: "sync dry-run missing job", args: func(d []string) []string {
			return joinArgs([]string{"sync", "--dry-run"}, d, []string{"job-missing"})
		}, wantErr: "plan job job-missing"},
		{name: "sync missing job", args: func(d []string) []string { return joinArgs([]string{"sync"}, d, []string{"job-missing"}) }, wantErr: "sync job job-missing"},
		{name: "versions list missing endpoint", args: func(d []string) []string {
			return joinArgs([]string{"versions", "list"}, d, []string{"ep-missing"})
		}, wantErr: "list versions"},
		{name: "versions restore missing endpoint", args: func(d []string) []string {
			return joinArgs([]string{"versions", "restore"}, d, []string{"--version", ".clouddock_versions/a.txt", "ep-missing"})
		}, wantErr: "restore version"},
		{name: "versions prune missing endpoint", args: func(d []string) []string {
			return joinArgs([]string{"versions", "prune"}, d, []string{"--dry-run", "ep-missing"})
		}, wantErr: "prune versions"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			args := tc.args(cliDirs(t))
			code, _, stderr := runCLI(args...)
			if code != 1 {
				t.Fatalf("run(%v) exit=%d, want 1 (stderr=%q)", args, code, stderr)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Fatalf("run(%v) stderr=%q, want it to contain %q", args, stderr, tc.wantErr)
			}
		})
	}
}

func TestCLI_SearchOrderAndEndpointFilters(t *testing.T) {
	t.Parallel()

	for _, order := range []string{"asc", "desc"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			args := joinArgs([]string{"search"}, cliDirs(t), []string{"--order", order, "--endpoint", "ep-a, ,ep-b", "--sort", "name", "report"})
			code, stdout, stderr := runCLI(args...)
			if code != 0 {
				t.Fatalf("run(%v) exit=%d stderr=%q", args, code, stderr)
			}
			if !strings.Contains(stdout, "Search hits: 0") {
				t.Fatalf("unexpected search output %q", stdout)
			}
		})
	}
}

// Config export/import read the passphrase from the environment, so these cases cannot run in parallel.
func TestCLI_ConfigExportImportErrors(t *testing.T) {
	const passEnv = "CLOUDDOCK_TEST_COVERAGE_PASS"
	t.Setenv(passEnv, "")

	dirs := cliDirs(t)
	backup := filepath.Join(t.TempDir(), "out.cdbackup")

	if code, _, stderr := runCLI(joinArgs([]string{"config", "export"}, dirs, []string{"--out", backup, "--passphrase-env", passEnv})...); code != 2 || !strings.Contains(stderr, "is empty") {
		t.Fatalf("export with empty passphrase exit=%d stderr=%q, want 2 + empty passphrase", code, stderr)
	}
	if code, _, stderr := runCLI(joinArgs([]string{"config", "import"}, dirs, []string{"--in", backup, "--passphrase-env", passEnv})...); code != 2 || !strings.Contains(stderr, "is empty") {
		t.Fatalf("import with empty passphrase exit=%d stderr=%q, want 2 + empty passphrase", code, stderr)
	}

	t.Setenv(passEnv, "short")
	if code, _, stderr := runCLI(joinArgs([]string{"config", "export"}, dirs, []string{"--out", backup, "--passphrase-env", passEnv})...); code != 1 || !strings.Contains(stderr, "export config") {
		t.Fatalf("export with short passphrase exit=%d stderr=%q, want 1 + export config error", code, stderr)
	}
	if code, _, stderr := runCLI(joinArgs([]string{"config", "export"}, blockedDataDir(t), []string{"--out", backup, "--passphrase-env", passEnv})...); code != 1 {
		t.Fatalf("export with broken data dir exit=%d stderr=%q, want 1", code, stderr)
	}

	t.Setenv(passEnv, "coverage-backup-passphrase-2026")
	missingParent := filepath.Join(t.TempDir(), "file-as-parent")
	if err := os.WriteFile(missingParent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badOut := filepath.Join(missingParent, "out.cdbackup")
	if code, _, stderr := runCLI(joinArgs([]string{"config", "export"}, dirs, []string{"--out", badOut, "--passphrase-env", passEnv})...); code != 1 || !strings.Contains(stderr, "write backup file") {
		t.Fatalf("export to unwritable path exit=%d stderr=%q, want 1 + write error", code, stderr)
	}

	if code, _, stderr := runCLI(joinArgs([]string{"config", "import"}, dirs, []string{"--in", filepath.Join(t.TempDir(), "missing.cdbackup"), "--passphrase-env", passEnv})...); code != 1 || !strings.Contains(stderr, "read backup file") {
		t.Fatalf("import of missing file exit=%d stderr=%q, want 1 + read error", code, stderr)
	}

	garbage := filepath.Join(t.TempDir(), "garbage.cdbackup")
	if err := os.WriteFile(garbage, []byte(`{"not":"a backup"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(joinArgs([]string{"config", "import"}, dirs, []string{"--in", garbage, "--passphrase-env", passEnv})...); code != 1 || !strings.Contains(stderr, "import config") {
		t.Fatalf("import of garbage exit=%d stderr=%q, want 1 + import error", code, stderr)
	}
	if code, _, stderr := runCLI(joinArgs([]string{"config", "import"}, blockedDataDir(t), []string{"--in", garbage, "--passphrase-env", passEnv})...); code != 1 {
		t.Fatalf("import with broken data dir exit=%d stderr=%q, want 1", code, stderr)
	}
}

func TestCLI_ServeRejectsNonLoopbackWithoutLAN(t *testing.T) {
	t.Parallel()

	args := joinArgs([]string{"serve", "--no-browser", "--addr", "0.0.0.0:0"}, cliDirs(t))
	code, _, stderr := runCLI(args...)
	if code != 1 || !strings.Contains(stderr, "initialize CloudDock") {
		t.Fatalf("run(%v) exit=%d stderr=%q, want 1 + initialize error", args, code, stderr)
	}
}

func TestCLI_ServeStartFailsWhenPortBusy(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	args := joinArgs([]string{"serve", "--no-browser", "--addr", ln.Addr().String()}, cliDirs(t))
	code, _, stderr := runCLI(args...)
	if code != 1 || !strings.Contains(stderr, "start CloudDock") {
		t.Fatalf("run(%v) exit=%d stderr=%q, want 1 + start error", args, code, stderr)
	}
}

func TestPrintBanner(t *testing.T) {
	t.Parallel()

	base := config.Config{DataDir: "data", LogDir: "logs", MaxWorkers: 4}

	tests := []struct {
		name       string
		cfg        func() config.Config
		listen     string
		bw         int
		want       []string
		wantAbsent []string
	}{
		{
			name:       "loopback",
			cfg:        func() config.Config { return base },
			listen:     "127.0.0.1:8090",
			want:       []string{"Loopback-only", "Listen:      127.0.0.1:8090", "Workers:     4"},
			wantAbsent: []string{"Bandwidth:"},
		},
		{
			name: "lan http without token",
			cfg: func() config.Config {
				c := base
				c.LANMode = true
				return c
			},
			bw:         512,
			want:       []string{"LAN mode (HTTP, token missing)", "Bandwidth:   512 KiB/s"},
			wantAbsent: []string{"Listen:"},
		},
		{
			name: "lan https with token",
			cfg: func() config.Config {
				c := base
				c.LANMode = true
				c.TLSCert = "cert.pem"
				c.TLSKey = "key.pem"
				c.APIToken = "tok"
				return c
			},
			want: []string{"LAN mode (HTTPS (TLS), Bearer token set)"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			cfg := tc.cfg()
			printBanner(&buf, cfg, "http://127.0.0.1:8090", tc.listen, tc.bw)
			out := buf.String()
			for _, w := range append(tc.want, config.Version, cfg.NetLogPath(), "Press Ctrl+C to stop.") {
				if !strings.Contains(out, w) {
					t.Errorf("banner missing %q:\n%s", w, out)
				}
			}
			for _, w := range tc.wantAbsent {
				if strings.Contains(out, w) {
					t.Errorf("banner unexpectedly contains %q:\n%s", w, out)
				}
			}
		})
	}
}

func TestBrowserCommand(t *testing.T) {
	t.Parallel()

	const target = "http://127.0.0.1:8090/"
	tests := []struct {
		goos     string
		wantName string
		wantArgs []string
	}{
		{goos: "windows", wantName: "rundll32", wantArgs: []string{"url.dll,FileProtocolHandler", target}},
		{goos: "darwin", wantName: "open", wantArgs: []string{target}},
		{goos: "linux", wantName: "xdg-open", wantArgs: []string{target}},
		{goos: "freebsd", wantName: "xdg-open", wantArgs: []string{target}},
	}
	for _, tc := range tests {
		t.Run(tc.goos, func(t *testing.T) {
			t.Parallel()
			name, args := browserCommand(tc.goos, target)
			if name != tc.wantName || strings.Join(args, "|") != strings.Join(tc.wantArgs, "|") {
				t.Fatalf("browserCommand(%q) = %q %v, want %q %v", tc.goos, name, args, tc.wantName, tc.wantArgs)
			}
		})
	}
}

func TestOpenBrowserRejectsUnsafeURLs(t *testing.T) {
	t.Parallel()

	// Only rejected inputs are exercised: a valid URL would launch a real browser.
	for _, raw := range []string{
		"file:///etc/passwd",
		"javascript:alert(1)",
		"ftp://127.0.0.1/",
		"http://",
		"http://[::1",
		"",
	} {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			if err := openBrowser(raw); err == nil {
				t.Fatalf("openBrowser(%q) = nil, want rejection", raw)
			}
		})
	}
}
