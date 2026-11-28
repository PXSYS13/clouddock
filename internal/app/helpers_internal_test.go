package app

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/domain"
)

func TestIsLANHostPattern(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want bool
	}{
		{in: "", want: false},
		{in: "   ", want: false},
		{in: "localhost", want: true},
		{in: "nas.local", want: true},
		{in: "router.lan.", want: true},
		{in: "box.home", want: true},
		{in: "svc.internal", want: true},
		{in: "*.local", want: true},
		{in: "*.office.lan", want: true},
		{in: "*.example.com", want: false},
		{in: "192.168.1.10", want: true},
		{in: "[::1]", want: true},
		{in: "100.64.1.1", want: true},
		{in: "8.8.8.8", want: false},
		{in: "10.0.0.0/8", want: true},
		{in: "100.64.0.0/10", want: true},
		{in: "8.8.8.0/24", want: false},
		{in: "not-a/prefix", want: false},
		{in: "nas", want: true},
		{in: "api.example.com", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			if got := isLANHostPattern(tc.in); got != tc.want {
				t.Fatalf("isLANHostPattern(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseEndpointHostSpec(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in        string
		wantHost  string
		wantPorts []int
		wantOK    bool
	}{
		{in: "", wantOK: false},
		{in: "API.Example.com.", wantHost: "api.example.com", wantOK: true},
		{in: "api.example.com:443", wantHost: "api.example.com", wantPorts: []int{443}, wantOK: true},
		{in: "[::1]:22", wantHost: "::1", wantPorts: []int{22}, wantOK: true},
		{in: "[fe80::1]", wantHost: "fe80::1", wantOK: true},
		{in: "host:0", wantOK: false},
		{in: "host:70000", wantOK: false},
		{in: "host:abc", wantOK: false},
		{in: ":443", wantOK: false},
		{in: "[]", wantOK: false},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			host, ports, ok := parseEndpointHostSpec(tc.in)
			if ok != tc.wantOK {
				t.Fatalf("parseEndpointHostSpec(%q) ok = %v, want %v", tc.in, ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if host != tc.wantHost || !reflect.DeepEqual(ports, tc.wantPorts) {
				t.Fatalf("parseEndpointHostSpec(%q) = %q %v, want %q %v", tc.in, host, ports, tc.wantHost, tc.wantPorts)
			}
		})
	}
}

func TestParseExplicitAllowLAN(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  map[string]string
		want bool
	}{
		{name: "nil", cfg: nil, want: false},
		{name: "missing", cfg: map[string]string{}, want: false},
		{name: "true", cfg: map[string]string{"allow_lan": " true "}, want: true},
		{name: "one", cfg: map[string]string{"allow_lan": "1"}, want: true},
		{name: "false", cfg: map[string]string{"allow_lan": "false"}, want: false},
		{name: "garbage", cfg: map[string]string{"allow_lan": "yes please"}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := parseExplicitAllowLAN(tc.cfg); got != tc.want {
				t.Fatalf("parseExplicitAllowLAN(%v) = %v, want %v", tc.cfg, got, tc.want)
			}
		})
	}
}

func TestIsSecurityOrDomainError(t *testing.T) {
	t.Parallel()

	for _, sentinel := range []error{
		domain.ErrNotFound,
		domain.ErrInvalidInput,
		domain.ErrPathTraversal,
		domain.ErrNetGuardBlocked,
		domain.ErrVaultLocked,
		domain.ErrHostKeyMismatch,
		domain.ErrHostKeyUntrusted,
		domain.ErrUnsupported,
	} {
		if !isSecurityOrDomainError(fmt.Errorf("wrapped: %w", sentinel)) {
			t.Errorf("isSecurityOrDomainError(%v) = false, want true", sentinel)
		}
	}
	if isSecurityOrDomainError(errors.New("network timeout")) {
		t.Errorf("plain error must not be classified as a domain error")
	}
	if isSecurityOrDomainError(nil) {
		t.Errorf("nil must not be classified as a domain error")
	}
}

func TestParseDedupDeleteError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want api.DedupDeleteError
	}{
		{
			in:   "ep-1:photos/a.jpg: delete: permission denied",
			want: api.DedupDeleteError{EndpointID: "ep-1", Path: "photos/a.jpg", Error: "delete: permission denied"},
		},
		{
			in:   "group 3: no copies left",
			want: api.DedupDeleteError{Error: "group 3: no copies left"},
		},
		{
			in:   "ep-only:no-second-colon",
			want: api.DedupDeleteError{Error: "ep-only:no-second-colon"},
		},
		{
			in:   "plain failure",
			want: api.DedupDeleteError{Error: "plain failure"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			if got := parseDedupDeleteError(tc.in); got != tc.want {
				t.Fatalf("parseDedupDeleteError(%q) = %+v, want %+v", tc.in, got, tc.want)
			}
		})
	}
}

func TestSanitizeArchiveSlug(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, in, fallback, want string
	}{
		{name: "simple", in: "My Photos", fallback: "ep-1", want: "My-Photos"},
		{name: "separators", in: "a/b\\c:d.e", fallback: "ep-1", want: "a-b-c-d-e"},
		{name: "drops symbols", in: "!!*?", fallback: "ep-1", want: "ep-1"},
		{name: "trims dashes", in: " ..name.. ", fallback: "ep-1", want: "name"},
		{name: "reserved device falls back", in: "CON", fallback: "ep-2", want: "ep-2"},
		{name: "bad fallback", in: "", fallback: "../x", want: "source"},
		{name: "empty everything", in: "", fallback: "", want: "source"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := sanitizeArchiveSlug(tc.in, tc.fallback); got != tc.want {
				t.Fatalf("sanitizeArchiveSlug(%q, %q) = %q, want %q", tc.in, tc.fallback, got, tc.want)
			}
		})
	}
}

func TestIsValidEndpointID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want bool
	}{
		{in: "", want: false},
		{in: "ep-123", want: true},
		{in: strings.Repeat("a", 128), want: true},
		{in: strings.Repeat("a", 129), want: false},
		{in: "a|b", want: false},
		{in: "a b", want: false},
		{in: "a\x00b", want: false},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("%.20q", tc.in), func(t *testing.T) {
			t.Parallel()
			if got := isValidEndpointID(tc.in); got != tc.want {
				t.Fatalf("isValidEndpointID(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseTokenURLHostPort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in           string
		wantHostPort string
		wantLAN      bool
		wantErr      bool
	}{
		{in: "https://oauth2.googleapis.com/token", wantHostPort: "oauth2.googleapis.com:443"},
		{in: "http://auth.example.com/token", wantHostPort: "auth.example.com:80"},
		{in: "https://Auth.Example.com:8443/t", wantHostPort: "auth.example.com:8443"},
		{in: "http://127.0.0.1:9000/token", wantHostPort: "127.0.0.1:9000", wantLAN: true},
		{in: "http://localhost/token", wantHostPort: "localhost:80", wantLAN: true},
		{in: "http://[::1]:7000/token", wantHostPort: "[::1]:7000", wantLAN: true},
		{in: "not a url", wantErr: true},
		{in: "://bad", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			hp, lan, err := parseTokenURLHostPort(tc.in)
			if tc.wantErr {
				if !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("parseTokenURLHostPort(%q) err = %v, want ErrInvalidInput", tc.in, err)
				}
				return
			}
			if err != nil || hp != tc.wantHostPort || lan != tc.wantLAN {
				t.Fatalf("parseTokenURLHostPort(%q) = %q %v %v, want %q %v", tc.in, hp, lan, err, tc.wantHostPort, tc.wantLAN)
			}
		})
	}
}

func TestIsLoopbackBindAddr(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in      string
		want    bool
		wantErr bool
	}{
		{in: "127.0.0.1:8090", want: true},
		{in: "localhost:8090", want: true},
		{in: "[::1]:8090", want: true},
		{in: "0.0.0.0:8090", want: false},
		{in: ":8090", want: false},
		{in: "192.168.1.5:8090", want: false},
		{in: "myhost:8090", want: false},
		{in: "no-port", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			got, err := isLoopbackBindAddr(tc.in)
			if tc.wantErr {
				if !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("isLoopbackBindAddr(%q) err = %v, want ErrInvalidInput", tc.in, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("isLoopbackBindAddr(%q) = %v, %v, want %v", tc.in, got, err, tc.want)
			}
		})
	}
}

func TestMergeEndpointCredentialsKeepsExistingWhenEmpty(t *testing.T) {
	t.Parallel()

	dst := domain.EndpointCredentials{
		Password:     "old-pw",
		AccessKey:    "old-ak",
		SecretKey:    "old-sk",
		AccessToken:  "old-at",
		RefreshToken: "old-rt",
		PrivateKey:   "old-pk",
		Passphrase:   "old-pp",
		ClientSecret: "old-cs",
		TokenExpiry:  1,
	}
	mergeEndpointCredentials(&dst, domain.EndpointCredentials{})
	if dst.Password != "old-pw" || dst.TokenExpiry != 1 || dst.ClientSecret != "old-cs" {
		t.Fatalf("empty merge must keep existing values, got %+v", dst)
	}

	src := domain.EndpointCredentials{
		Password:     "pw",
		AccessKey:    "ak",
		SecretKey:    "sk",
		AccessToken:  "at",
		RefreshToken: "rt",
		PrivateKey:   "pk",
		Passphrase:   "pp",
		ClientSecret: "cs",
		TokenExpiry:  2,
	}
	mergeEndpointCredentials(&dst, src)
	if dst != src {
		t.Fatalf("full merge = %+v, want %+v", dst, src)
	}
}

func TestNormalizeAndValidatePinned(t *testing.T) {
	t.Parallel()

	base := func() domain.PinnedFolder {
		return domain.PinnedFolder{
			ID:        "pf-1",
			LocalPath: t.TempDir(),
			Targets:   []domain.FolderTarget{{EndpointID: "ep-1", RemotePrefix: "backup"}},
		}
	}

	t.Run("defaults filled", func(t *testing.T) {
		t.Parallel()
		pf := base()
		pf.ScheduleCron = " @daily "
		if err := normalizeAndValidatePinned(&pf); err != nil {
			t.Fatalf("normalizeAndValidatePinned: %v", err)
		}
		tgt := pf.Targets[0]
		if pf.Label == "" || pf.ScheduleCron != "@daily" {
			t.Fatalf("label/cron not normalized: %+v", pf)
		}
		if !strings.HasPrefix(tgt.ID, "tgt-") || tgt.PinnedFolderID != "pf-1" {
			t.Fatalf("target id/link not set: %+v", tgt)
		}
		if tgt.SyncMode != domain.SyncTwoWay || tgt.ConflictPolicy != domain.ConflictKeepBoth {
			t.Fatalf("target defaults = %q/%q", tgt.SyncMode, tgt.ConflictPolicy)
		}
	})

	errCases := []struct {
		name   string
		mutate func(pf *domain.PinnedFolder)
		want   error
	}{
		{name: "empty path", mutate: func(pf *domain.PinnedFolder) { pf.LocalPath = "  " }, want: domain.ErrInvalidInput},
		{name: "unc path", mutate: func(pf *domain.PinnedFolder) { pf.LocalPath = `\\server\share` }, want: domain.ErrPathTraversal},
		{name: "bad cron", mutate: func(pf *domain.PinnedFolder) { pf.ScheduleCron = "not cron" }, want: domain.ErrInvalidInput},
		{name: "missing endpoint", mutate: func(pf *domain.PinnedFolder) { pf.Targets[0].EndpointID = "" }, want: domain.ErrInvalidInput},
		{name: "bad prefix", mutate: func(pf *domain.PinnedFolder) { pf.Targets[0].RemotePrefix = "../up" }, want: domain.ErrPathTraversal},
		{name: "bad sync mode", mutate: func(pf *domain.PinnedFolder) { pf.Targets[0].SyncMode = "sideways" }, want: domain.ErrInvalidInput},
		{name: "bad conflict", mutate: func(pf *domain.PinnedFolder) { pf.Targets[0].ConflictPolicy = "coinflip" }, want: domain.ErrInvalidInput},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pf := base()
			tc.mutate(&pf)
			if err := normalizeAndValidatePinned(&pf); !errors.Is(err, tc.want) {
				t.Fatalf("normalizeAndValidatePinned err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestNormalizeAndValidateJob(t *testing.T) {
	t.Parallel()

	a := &App{}
	a.cfg.MaxWorkers = 3

	base := func() domain.SyncJob {
		return domain.SyncJob{
			Name:    "  nightly  ",
			Type:    domain.JobCloudSync,
			Source:  domain.EndpointRef{EndpointID: "src", Prefix: "in"},
			Targets: []domain.EndpointRef{{EndpointID: "dst", Prefix: "out"}},
		}
	}

	t.Run("defaults filled", func(t *testing.T) {
		t.Parallel()
		job := base()
		job.ScheduleCron = " @hourly "
		if err := a.normalizeAndValidateJob(&job); err != nil {
			t.Fatalf("normalizeAndValidateJob: %v", err)
		}
		if job.Name != "nightly" || job.Concurrency != 3 || job.ScheduleCron != "@hourly" {
			t.Fatalf("job not normalized: %+v", job)
		}
	})

	errCases := []struct {
		name   string
		mutate func(j *domain.SyncJob)
		want   error
	}{
		{name: "empty name", mutate: func(j *domain.SyncJob) { j.Name = " " }, want: domain.ErrInvalidInput},
		{name: "bad type", mutate: func(j *domain.SyncJob) { j.Type = "teleport" }, want: domain.ErrInvalidInput},
		{name: "bad source prefix", mutate: func(j *domain.SyncJob) { j.Source.Prefix = "../x" }, want: domain.ErrPathTraversal},
		{name: "bad target prefix", mutate: func(j *domain.SyncJob) { j.Targets[0].Prefix = "../x" }, want: domain.ErrPathTraversal},
		{name: "bad sync mode", mutate: func(j *domain.SyncJob) { j.SyncMode = "sideways" }, want: domain.ErrInvalidInput},
		{name: "bad conflict", mutate: func(j *domain.SyncJob) { j.ConflictPolicy = "coinflip" }, want: domain.ErrInvalidInput},
		{name: "bad cron", mutate: func(j *domain.SyncJob) { j.ScheduleCron = "every tuesday" }, want: domain.ErrInvalidInput},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			job := base()
			tc.mutate(&job)
			if err := a.normalizeAndValidateJob(&job); !errors.Is(err, tc.want) {
				t.Fatalf("normalizeAndValidateJob err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestValidateOAuthRedirectURI(t *testing.T) {
	t.Parallel()

	loopback := &App{}
	loopback.cfg.Addr = "127.0.0.1:8090"

	tlsApp := &App{}
	tlsApp.cfg.Addr = "127.0.0.1:8443"
	tlsApp.cfg.TLSCert = "cert.pem"
	tlsApp.cfg.TLSKey = "key.pem"

	unbound := &App{}
	unbound.cfg.Addr = "127.0.0.1:0"

	tests := []struct {
		name    string
		app     *App
		uri     string
		wantErr bool
	}{
		{name: "loopback ok", app: loopback, uri: "http://127.0.0.1:8090/oauth/callback"},
		{name: "localhost ok", app: loopback, uri: "http://localhost:8090/oauth/callback"},
		{name: "ipv6 loopback ok", app: loopback, uri: "http://[::1]:8090/oauth/callback"},
		{name: "https with tls ok", app: tlsApp, uri: "https://127.0.0.1:8443/oauth/callback"},
		{name: "http when tls required", app: tlsApp, uri: "http://127.0.0.1:8443/oauth/callback", wantErr: true},
		{name: "https without tls", app: loopback, uri: "https://127.0.0.1:8090/oauth/callback", wantErr: true},
		{name: "query rejected", app: loopback, uri: "http://127.0.0.1:8090/oauth/callback?x=1", wantErr: true},
		{name: "fragment rejected", app: loopback, uri: "http://127.0.0.1:8090/oauth/callback#f", wantErr: true},
		{name: "userinfo rejected", app: loopback, uri: "http://u:p@127.0.0.1:8090/oauth/callback", wantErr: true},
		{name: "wrong path", app: loopback, uri: "http://127.0.0.1:8090/other", wantErr: true},
		{name: "missing host", app: loopback, uri: "http:///oauth/callback", wantErr: true},
		{name: "wrong port", app: loopback, uri: "http://127.0.0.1:9999/oauth/callback", wantErr: true},
		{name: "default port mismatch", app: loopback, uri: "http://127.0.0.1/oauth/callback", wantErr: true},
		{name: "foreign host", app: loopback, uri: "http://evil.example.com:8090/oauth/callback", wantErr: true},
		{name: "unbound port", app: unbound, uri: "http://127.0.0.1:0/oauth/callback", wantErr: true},
		{name: "unparseable", app: loopback, uri: "http://[::1", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.app.validateOAuthRedirectURI(tc.uri)
			if tc.wantErr {
				if !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("validateOAuthRedirectURI(%q) err = %v, want ErrInvalidInput", tc.uri, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateOAuthRedirectURI(%q) unexpected err: %v", tc.uri, err)
			}
		})
	}
}

func TestBuildEndpointNetGuardRules(t *testing.T) {
	t.Parallel()

	if rules := buildEndpointNetGuardRules("ep", nil, true, false, time.Time{}); rules != nil {
		t.Fatalf("no hosts must yield nil rules, got %v", rules)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rules := buildEndpointNetGuardRules("ep", []string{"nas.local:22", "", "api.example.com", "*.lan", "*.example.com"}, true, false, now)
	if len(rules) != 4 {
		t.Fatalf("got %d rules, want 4 (empty spec skipped): %+v", len(rules), rules)
	}
	wantLAN := map[string]bool{"nas.local": true, "api.example.com": false, "*.lan": true, "*.example.com": false}
	for _, r := range rules {
		if r.EndpointID != "ep" || !r.Enabled || !r.CreatedAt.Equal(now) {
			t.Fatalf("rule metadata wrong: %+v", r)
		}
		if want, ok := wantLAN[r.HostPattern]; !ok || r.AllowLANIP != want {
			t.Fatalf("rule %q AllowLANIP = %v, want %v", r.HostPattern, r.AllowLANIP, want)
		}
	}

	explicit := buildEndpointNetGuardRules("ep", []string{"api.example.com"}, true, true, now)
	if len(explicit) != 1 || !explicit[0].AllowLANIP {
		t.Fatalf("explicit allow_lan must permit LAN for non-wildcard hosts: %+v", explicit)
	}
	noLAN := buildEndpointNetGuardRules("ep", []string{"nas.local"}, false, true, now)
	if len(noLAN) != 1 || noLAN[0].AllowLANIP {
		t.Fatalf("allowLAN=false must never permit LAN: %+v", noLAN)
	}
}
