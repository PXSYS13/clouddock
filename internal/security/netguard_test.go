package security

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/provider"
)

// Compile-time check that *NetGuard satisfies provider.NetTransport.
var _ provider.NetTransport = (*NetGuard)(nil)

func readAuditLog(t *testing.T, logPath string) []domain.NetAuditEntry {
	t.Helper()
	f, err := os.Open(logPath)
	if err != nil {
		t.Fatalf("open audit log %s: %v", logPath, err)
	}
	defer f.Close()

	var entries []domain.NetAuditEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e domain.NetAuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("invalid JSONL entry %q: %v", line, err)
		}
		entries = append(entries, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan audit log: %v", err)
	}
	return entries
}

func serverHostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse url %q: %v", rawURL, err)
	}
	h, pStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split host port %q: %v", u.Host, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("atoi port %q: %v", pStr, err)
	}
	return h, p
}

func TestNetGuardDefaultDenyAndAudit(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "logs", "network.log")
	bus := events.NewBus(32)
	subCh, unsub := bus.Subscribe(16, 0)
	defer unsub()

	ng, err := NewNetGuard(logPath, bus)
	if err != nil {
		t.Fatalf("NewNetGuard: %v", err)
	}
	defer ng.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := ng.HTTPClient("ep-unconfigured", 5*time.Second, nil)
	resp, err := client.Get(srv.URL + "/secret/path?access_token=SHOULD_NOT_BE_LOGGED")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected default-deny to block unconfigured host")
	}
	if !errors.Is(err, domain.ErrNetGuardBlocked) {
		t.Errorf("expected ErrNetGuardBlocked, got %v", err)
	}

	// Verify stats.
	allowed, blocked := ng.Stats()
	if allowed != 0 || blocked == 0 {
		t.Errorf("Stats() = (%d, %d), want (0, >=1)", allowed, blocked)
	}

	// Verify file log.
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read network.log: %v", err)
	}
	if strings.Contains(string(rawLog), "SHOULD_NOT_BE_LOGGED") || strings.Contains(string(rawLog), "access_token") {
		t.Fatalf("query string leaked into network.log: %s", rawLog)
	}

	entries := readAuditLog(t, logPath)
	if len(entries) == 0 {
		t.Fatal("expected at least one BLOCK entry in network.log")
	}
	if entries[0].Decision != "BLOCK" {
		t.Errorf("decision = %q, want BLOCK", entries[0].Decision)
	}
	if entries[0].Path != "/secret/path" {
		t.Errorf("path = %q, want /secret/path", entries[0].Path)
	}

	// Verify bus published netguard.entry.
	select {
	case ev := <-subCh:
		if ev.Type != "netguard.entry" {
			t.Errorf("event type = %q, want netguard.entry", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for netguard.entry event on bus")
	}

	// Verify RecentLogs filtering.
	blockedLogs := ng.RecentLogs(10, "BLOCK")
	if len(blockedLogs) != len(entries) {
		t.Errorf("RecentLogs BLOCK count = %d, want %d", len(blockedLogs), len(entries))
	}
	if allowLogs := ng.RecentLogs(10, "ALLOW"); len(allowLogs) != 0 {
		t.Errorf("RecentLogs ALLOW count = %d, want 0", len(allowLogs))
	}
}

func TestNetGuardHostMatching(t *testing.T) {
	ng, err := NewNetGuard("", nil)
	if err != nil {
		t.Fatalf("NewNetGuard: %v", err)
	}
	defer ng.Close()

	ng.SetRules([]domain.NetGuardRule{
		{ID: "r-exact", EndpointID: "ep1", HostPattern: "cloud-api.yandex.net", Ports: []int{443}, Enabled: true},
		{ID: "r-wild", EndpointID: "ep1", HostPattern: "*.yandex.net", Ports: []int{443}, Enabled: true},
		{ID: "r-bare-star", EndpointID: "ep1", HostPattern: "*", Ports: []int{443}, Enabled: true},
		{ID: "r-star-dot", EndpointID: "ep1", HostPattern: "*.", Ports: []int{443}, Enabled: true},
		{ID: "r-bad-wild", EndpointID: "ep1", HostPattern: "*yandex.net", Ports: []int{443}, Enabled: true},
		{ID: "r-disabled", EndpointID: "ep1", HostPattern: "disabled.example.com", Ports: []int{443}, Enabled: false},
		{ID: "r-cidr", EndpointID: "ep-nas", HostPattern: "192.168.10.0/24", Ports: []int{5006}, AllowLANIP: true, Enabled: true},
		{ID: "r-cidr-v4-8", EndpointID: "ep-nas", HostPattern: "10.0.0.0/8", Ports: []int{443}, AllowLANIP: true, Enabled: true},
		{ID: "r-cidr-v6-32", EndpointID: "ep-nas", HostPattern: "fd00:1234::/32", Ports: []int{443}, AllowLANIP: true, Enabled: true},
		{ID: "r-cidr-all-v4", EndpointID: "ep-broad", HostPattern: "0.0.0.0/0", Ports: []int{443}, Enabled: true},
		{ID: "r-cidr-broad-v4", EndpointID: "ep-broad", HostPattern: "10.0.0.0/7", Ports: []int{443}, Enabled: true},
		{ID: "r-cidr-all-v6", EndpointID: "ep-broad", HostPattern: "::/0", Ports: []int{443}, Enabled: true},
		{ID: "r-cidr-broad-v6", EndpointID: "ep-broad", HostPattern: "2001::/16", Ports: []int{443}, Enabled: true},
		{ID: "r-cidr-4in6-all", EndpointID: "ep-broad", HostPattern: "::ffff:0.0.0.0/96", Ports: []int{443}, Enabled: true},
		{ID: "r-ip", EndpointID: "ep-nas", HostPattern: "10.0.0.5", AllowLANIP: true, Enabled: true},
		{ID: "r-global", HostPattern: "global.example.com", Ports: []int{443}, Enabled: true},
	})

	tests := []struct {
		name       string
		endpointID string
		host       string
		port       int
		wantAllow  bool
		wantLAN    bool
	}{
		{name: "exact match", endpointID: "ep1", host: "cloud-api.yandex.net", port: 443, wantAllow: true},
		{name: "exact match uppercase and trailing dot", endpointID: "ep1", host: "CLOUD-API.YANDEX.NET.", port: 443, wantAllow: true},
		{name: "exact match wrong port", endpointID: "ep1", host: "cloud-api.yandex.net", port: 80, wantAllow: false},
		{name: "wildcard subdomain", endpointID: "ep1", host: "downloader.disk.yandex.net", port: 443, wantAllow: true},
		{name: "wildcard rejects apex domain", endpointID: "ep1", host: "yandex.net", port: 443, wantAllow: false},
		{name: "wildcard rejects evilyandex.net", endpointID: "ep1", host: "evilyandex.net", port: 443, wantAllow: false},
		{name: "wildcard rejects leading dot", endpointID: "ep1", host: ".yandex.net", port: 443, wantAllow: false},
		{name: "bare star never matches", endpointID: "ep1", host: "evil.example.org", port: 443, wantAllow: false},
		{name: "disabled rule ignored", endpointID: "ep1", host: "disabled.example.com", port: 443, wantAllow: false},
		{name: "endpoint isolation blocks ep2", endpointID: "ep2", host: "cloud-api.yandex.net", port: 443, wantAllow: false},
		{name: "global rule applies to any endpoint", endpointID: "ep2", host: "global.example.com", port: 443, wantAllow: true},
		{name: "CIDR match with LAN", endpointID: "ep-nas", host: "192.168.10.42", port: 5006, wantAllow: true, wantLAN: true},
		{name: "CIDR /8 IPv4 allowed", endpointID: "ep-nas", host: "10.20.30.40", port: 443, wantAllow: true, wantLAN: true},
		{name: "CIDR /32 IPv6 allowed", endpointID: "ep-nas", host: "fd00:1234::1", port: 443, wantAllow: true, wantLAN: true},
		{name: "CIDR 0.0.0.0/0 rejected", endpointID: "ep-broad", host: "93.184.216.34", port: 443, wantAllow: false},
		{name: "CIDR /7 IPv4 rejected", endpointID: "ep-broad", host: "10.1.2.3", port: 443, wantAllow: false},
		{name: "CIDR ::/0 rejected", endpointID: "ep-broad", host: "2001:db8::1", port: 443, wantAllow: false},
		{name: "CIDR /16 IPv6 rejected", endpointID: "ep-broad", host: "2001:4860::1", port: 443, wantAllow: false},
		{name: "CIDR ::ffff:0.0.0.0/96 rejected", endpointID: "ep-broad", host: "1.2.3.4", port: 443, wantAllow: false},
		{name: "CIDR outside subnet", endpointID: "ep-nas", host: "192.168.11.42", port: 5006, wantAllow: false},
		{name: "IP literal any port", endpointID: "ep-nas", host: "10.0.0.5", port: 2222, wantAllow: true, wantLAN: true},
		{name: "IPv4-mapped IPv6 matches CIDR", endpointID: "ep-nas", host: "::ffff:192.168.10.9", port: 5006, wantAllow: true, wantLAN: true},
		{name: "invalid port zero", endpointID: "ep1", host: "cloud-api.yandex.net", port: 0, wantAllow: false},
		{name: "empty host", endpointID: "ep1", host: "", port: 443, wantAllow: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allowed, rule, allowLAN := ng.CheckHost(tt.endpointID, tt.host, tt.port)
			if allowed != tt.wantAllow {
				t.Errorf("CheckHost(%q, %q, %d) allowed=%v, want %v (rule=%q)", tt.endpointID, tt.host, tt.port, allowed, tt.wantAllow, rule)
			}
			if allowed && rule == "" {
				t.Errorf("expected non-empty rule name when allowed")
			}
			if allowLAN != tt.wantLAN {
				t.Errorf("CheckHost allowLAN=%v, want %v", allowLAN, tt.wantLAN)
			}
		})
	}
}

func TestNetGuardRuleManagement(t *testing.T) {
	ng, err := NewNetGuard("", nil)
	if err != nil {
		t.Fatalf("NewNetGuard: %v", err)
	}
	defer ng.Close()

	ng.AddRule(domain.NetGuardRule{ID: "g1", HostPattern: "global.test", Ports: []int{443}, Enabled: true})
	ng.SyncEndpointRules("ep1", []string{"a.example.com:443", "b.example.com:8443"}, false)
	ng.SyncEndpointRules("ep2", []string{"192.168.1.50:5006"}, true)

	if ok, _, _ := ng.CheckHost("ep1", "a.example.com", 443); !ok {
		t.Fatal("expected a.example.com:443 allowed for ep1")
	}

	// Re-syncing ep1 replaces ep1 rules without touching g1 or ep2.
	ng.SyncEndpointRules("ep1", []string{"c.example.com:443"}, false)
	if ok, _, _ := ng.CheckHost("ep1", "a.example.com", 443); ok {
		t.Fatal("expected old ep1 rule a.example.com to be removed on resync")
	}
	if ok, _, _ := ng.CheckHost("ep1", "c.example.com", 443); !ok {
		t.Fatal("expected new ep1 rule c.example.com to be active")
	}
	if ok, _, _ := ng.CheckHost("ep2", "192.168.1.50", 5006); !ok {
		t.Fatal("expected ep2 rule to remain intact")
	}
	if ok, _, _ := ng.CheckHost("ep2", "global.test", 443); !ok {
		t.Fatal("expected global rule g1 to remain intact")
	}

	// AddRule with same ID updates in place.
	ng.AddRule(domain.NetGuardRule{ID: "g1", HostPattern: "global2.test", Ports: []int{443}, Enabled: true})
	if ok, _, _ := ng.CheckHost("ep2", "global.test", 443); ok {
		t.Fatal("expected updated rule g1 to replace old pattern")
	}
	if ok, _, _ := ng.CheckHost("ep2", "global2.test", 443); !ok {
		t.Fatal("expected updated rule g1 pattern global2.test to match")
	}

	// RemoveRule removes g1.
	ng.RemoveRule("g1")
	if ok, _, _ := ng.CheckHost("ep2", "global2.test", 443); ok {
		t.Fatal("expected removed rule g1 not to match")
	}

	// ListRules returns defensive copy.
	rules := ng.ListRules()
	if len(rules) == 0 {
		t.Fatal("expected non-empty rules list")
	}
	rules[0].HostPattern = "mutated.evil"
	if ok, _, _ := ng.CheckHost("ep1", "mutated.evil", 443); ok {
		t.Fatal("mutating returned ListRules slice affected internal state")
	}
}

func TestNetGuardIPBlockingAndLoopbackPolicy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	host, port := serverHostPort(t, srv.URL)

	t.Run("link-local metadata blocked even when allowLAN is true", func(t *testing.T) {
		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		ng.SyncEndpointRules("ep-lan", []string{"169.254.169.254:80", "[fe80::1]:80", "0.0.0.0:80", "224.0.0.1:80"}, true)

		for _, addr := range []string{"169.254.169.254:80", "[fe80::1]:80", "0.0.0.0:80", "224.0.0.1:80"} {
			conn, err := ng.DialContext(context.Background(), "ep-lan", "tcp", addr)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("expected %s to be blocked even with allowLAN=true", addr)
			}
			if !errors.Is(err, domain.ErrNetGuardBlocked) {
				t.Errorf("%s: expected ErrNetGuardBlocked, got %v", addr, err)
			}
		}
	})

	t.Run("loopback blocked when allowLAN=false and allowed when allowLAN=true", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "network.log")
		ng, err := NewNetGuard(logPath, nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		addr := net.JoinHostPort(host, strconv.Itoa(port))

		// Allow host in rule, but allowLAN=false -> must BLOCK loopback IP!
		ng.SyncEndpointRules("ep-no-lan", []string{addr}, false)
		cNoLAN := ng.HTTPClient("ep-no-lan", 5*time.Second, nil)
		resp, err := cNoLAN.Get(srv.URL + "/ping")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected loopback to be blocked when allowLAN=false")
		}
		if !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("expected ErrNetGuardBlocked, got %v", err)
		}

		// Now allowLAN=true -> must ALLOW and strip query string from log!
		ng.SyncEndpointRules("ep-lan", []string{addr}, true)
		cLAN := ng.HTTPClient("ep-lan", 5*time.Second, nil)
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/files?token=TOP_SECRET_QUERY&sig=abc", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer ULTRA_SECRET_HEADER")
		resp, err = cLAN.Do(req)
		if err != nil {
			t.Fatalf("expected loopback request to succeed with allowLAN=true, got: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want 200", resp.StatusCode)
		}

		rawLog, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("ReadFile network.log: %v", err)
		}
		logText := string(rawLog)
		for _, forbidden := range []string{"TOP_SECRET_QUERY", "token=", "ULTRA_SECRET_HEADER", "sig=abc"} {
			if strings.Contains(logText, forbidden) {
				t.Errorf("network.log leaked %q:\n%s", forbidden, logText)
			}
		}
		entries := readAuditLog(t, logPath)
		var sawAllow bool
		for _, e := range entries {
			if e.Decision == "ALLOW" && e.Path == "/api/files" && e.Method == "GET" {
				sawAllow = true
			}
		}
		if !sawAllow {
			t.Errorf("expected ALLOW log entry for GET /api/files, got %+v", entries)
		}
	})

	t.Run("self-SSRF blocked even when allowLAN=true", func(t *testing.T) {
		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		selfAddr := srv.Listener.Addr().String()
		ng.SetSelfAddr(selfAddr)
		ng.SyncEndpointRules("ep-self", []string{selfAddr}, true)

		c := ng.HTTPClient("ep-self", 5*time.Second, nil)
		resp, err := c.Get(srv.URL + "/api/v1/secrets")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected self-SSRF to own listening port to be blocked")
		}
		if !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("expected ErrNetGuardBlocked, got %v", err)
		}
	})

	t.Run("DNS resolution to link-local metadata IP blocked", func(t *testing.T) {
		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		ng.lookupIP = func(ctx context.Context, h string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		}
		ng.SyncEndpointRules("ep-dns", []string{"rebind.example.com:80"}, true)

		conn, err := ng.DialContext(context.Background(), "ep-dns", "tcp", "rebind.example.com:80")
		if err == nil {
			_ = conn.Close()
			t.Fatal("expected DNS rebinding to 169.254.169.254 to be blocked")
		}
		if !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("expected ErrNetGuardBlocked, got %v", err)
		}
	})

	t.Run("direct DialContext allows pinned TCP and blocks private/reserved/invalid", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()

		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		// Direct TCP dial succeeds when allowed with allowLAN=true.
		ng.SyncEndpointRules("ep-tcp", []string{ln.Addr().String(), "private.test:443", "reserved.test:443", "faildns.test:443"}, true)
		conn, err := ng.DialContext(context.Background(), "ep-tcp", "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("direct DialContext failed: %v", err)
		}
		_ = conn.Close()

		// Wildcard SetSelfAddr(":port") blocks self-SSRF too, then clearing re-allows.
		_, pStr, _ := net.SplitHostPort(ln.Addr().String())
		ng.SetSelfAddr(":" + pStr)
		if c, err := ng.DialContext(context.Background(), "ep-tcp", "tcp", ln.Addr().String()); err == nil {
			_ = c.Close()
			t.Fatal("expected wildcard SetSelfAddr to block self-SSRF")
		}
		ng.SetSelfAddr("")

		// Invalid dial addr & invalid port blocked.
		if _, err := ng.DialContext(context.Background(), "ep-tcp", "tcp", "no-port"); !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("expected ErrNetGuardBlocked for missing port, got %v", err)
		}
		if _, err := ng.DialContext(context.Background(), "ep-tcp", "tcp", "example.com:99999"); !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("expected ErrNetGuardBlocked for port > 65535, got %v", err)
		}

		// Reserved range (203.0.113.5 TEST-NET-3) blocked even when allowLAN=true.
		ng.lookupIP = func(ctx context.Context, h string) ([]net.IPAddr, error) {
			switch h {
			case "reserved.test":
				return []net.IPAddr{{IP: net.ParseIP("203.0.113.5")}}, nil
			case "private.test":
				return []net.IPAddr{{IP: net.ParseIP("10.0.0.1")}}, nil
			default:
				return nil, errors.New("nxdomain")
			}
		}
		if _, err := ng.DialContext(context.Background(), "ep-tcp", "tcp", "reserved.test:443"); !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("expected reserved IP blocked, got %v", err)
		}
		if _, err := ng.DialContext(context.Background(), "ep-tcp", "tcp", "faildns.test:443"); !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("expected DNS failure blocked, got %v", err)
		}

		// Private RFC1918 IP blocked when allowLAN=false.
		ng.SyncEndpointRules("ep-nolan", []string{"private.test:443"}, false)
		if _, err := ng.DialContext(context.Background(), "ep-nolan", "tcp", "private.test:443"); !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("expected RFC1918 IP blocked when allowLAN=false, got %v", err)
		}
	})
}

func TestNetGuardRedirects(t *testing.T) {
	t.Run("cross-origin redirect to blocked host fails", func(t *testing.T) {
		blockedTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer blockedTarget.Close()

		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, blockedTarget.URL+"/steal", http.StatusFound)
		}))
		defer origin.Close()

		ng, err := NewNetGuard(filepath.Join(t.TempDir(), "network.log"), nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		ng.SyncEndpointRules("ep-r", []string{origin.Listener.Addr().String()}, true)
		c := ng.HTTPClient("ep-r", 5*time.Second, nil)
		resp, err := c.Get(origin.URL + "/start")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected redirect to blocked host to fail")
		}
		if !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("expected ErrNetGuardBlocked, got %v", err)
		}
	})

	t.Run("cross-origin redirect to allowed host strips sensitive headers", func(t *testing.T) {
		var receivedHeaders http.Header
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			receivedHeaders = r.Header.Clone()
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/download", http.StatusFound)
		}))
		defer origin.Close()

		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		ng.SyncEndpointRules("ep-r", []string{
			origin.Listener.Addr().String(),
			target.Listener.Addr().String(),
		}, true)

		c := ng.HTTPClient("ep-r", 5*time.Second, nil)
		req, err := http.NewRequest(http.MethodGet, origin.URL+"/start", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer SECRET")
		req.Header.Set("Cookie", "session=SECRET")
		req.Header.Set("Proxy-Authorization", "Basic SECRET")
		req.Header.Set("X-Amz-Security-Token", "AMZ_SECRET")
		req.Header.Set("X-Custom-Safe", "keep-me")

		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("redirect to allowed host failed: %v", err)
		}
		_ = resp.Body.Close()

		for _, h := range []string{"Authorization", "Cookie", "Proxy-Authorization", "X-Amz-Security-Token"} {
			if got := receivedHeaders.Get(h); got != "" {
				t.Errorf("header %s was NOT stripped on cross-origin redirect: got %q", h, got)
			}
		}
		if got := receivedHeaders.Get("X-Custom-Safe"); got != "keep-me" {
			t.Errorf("X-Custom-Safe = %q, want keep-me", got)
		}
	})

	t.Run("multi-hop cross-origin redirect A->B->B2 keeps headers stripped", func(t *testing.T) {
		var finalAuth, finalAmz string
		var target *httptest.Server
		target = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hop" {
				http.Redirect(w, r, target.URL+"/final", http.StatusFound)
				return
			}
			finalAuth = r.Header.Get("Authorization")
			finalAmz = r.Header.Get("X-Amz-Security-Token")
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/hop", http.StatusFound)
		}))
		defer origin.Close()

		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()
		ng.SyncEndpointRules("ep-mh", []string{
			origin.Listener.Addr().String(),
			target.Listener.Addr().String(),
		}, true)

		c := ng.HTTPClient("ep-mh", 5*time.Second, nil)
		defer c.CloseIdleConnections()
		req, _ := http.NewRequest(http.MethodGet, origin.URL+"/start", nil)
		req.Header.Set("Authorization", "Bearer SECRET")
		req.Header.Set("X-Amz-Security-Token", "AMZ_SECRET")

		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("multi-hop redirect failed: %v", err)
		}
		_ = resp.Body.Close()

		if finalAuth != "" || finalAmz != "" {
			t.Errorf("headers re-leaked on A->B->B2 redirect: auth=%q amz=%q", finalAuth, finalAmz)
		}
	})

	t.Run("same-origin redirect preserves Authorization header", func(t *testing.T) {
		var gotAuth string
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/a" {
				http.Redirect(w, r, srv.URL+"/b", http.StatusFound)
				return
			}
			gotAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()
		ng.SyncEndpointRules("ep-so", []string{srv.Listener.Addr().String()}, true)

		c := ng.HTTPClient("ep-so", 5*time.Second, nil)
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/a", nil)
		req.Header.Set("Authorization", "Bearer SAME_ORIGIN_OK")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("same-origin redirect failed: %v", err)
		}
		_ = resp.Body.Close()
		if gotAuth != "Bearer SAME_ORIGIN_OK" {
			t.Errorf("same-origin Authorization = %q, want Bearer SAME_ORIGIN_OK", gotAuth)
		}
	})

	t.Run("HTTPS to HTTP downgrade redirect blocked", func(t *testing.T) {
		plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer plainTarget.Close()

		tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plainTarget.URL+"/plain", http.StatusFound)
		}))
		defer tlsOrigin.Close()

		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		ng.SyncEndpointRules("ep-tls", []string{
			tlsOrigin.Listener.Addr().String(),
			plainTarget.Listener.Addr().String(),
		}, true)

		baseTLSCfg := tlsOrigin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		c := ng.HTTPClient("ep-tls", 5*time.Second, baseTLSCfg)
		resp, err := c.Get(tlsOrigin.URL + "/secure")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected HTTPS->HTTP redirect downgrade to be blocked")
		}
		if !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("expected ErrNetGuardBlocked, got %v", err)
		}
	})

	t.Run("max 5 redirects enforced", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			step, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/step/"))
			maxStep, _ := strconv.Atoi(r.URL.Query().Get("max"))
			if step < maxStep {
				http.Redirect(w, r, fmt.Sprintf("%s/step/%d?max=%d", srv.URL, step+1, maxStep), http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()
		ng.SyncEndpointRules("ep-chain", []string{srv.Listener.Addr().String()}, true)
		c := ng.HTTPClient("ep-chain", 5*time.Second, nil)

		// 5 redirects must succeed.
		resp, err := c.Get(srv.URL + "/step/0?max=5")
		if err != nil {
			t.Fatalf("5 redirects should succeed, got: %v", err)
		}
		_ = resp.Body.Close()

		// 6 redirects must fail.
		resp, err = c.Get(srv.URL + "/step/0?max=6")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("6 redirects should fail")
		}
	})
}

func TestNetGuardLogRotationAndRingBuffer(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "network.log")
	ng, err := NewNetGuard(logPath, nil)
	if err != nil {
		t.Fatalf("NewNetGuard: %v", err)
	}
	defer ng.Close()

	// Set a small rotation threshold for testing.
	ng.maxLogBytes = 1024

	// Generate > 1050 blocked dial attempts to exercise both rotation and 1000-entry ring buffer.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 265; j++ {
				_, _ = ng.DialContext(context.Background(), "ep-rot", "tcp", fmt.Sprintf("blocked-%d-%d.example.com:443", worker, j))
			}
		}(i)
	}
	wg.Wait()

	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Errorf("expected rotated backup log %s.1 to exist: %v", logPath, err)
	}

	recent := ng.RecentLogs(0, "")
	if len(recent) != maxAuditRingSize {
		t.Errorf("ring buffer length = %d, want %d", len(recent), maxAuditRingSize)
	}
	limited := ng.RecentLogs(25, "BLOCK")
	if len(limited) != 25 {
		t.Errorf("RecentLogs(25, BLOCK) length = %d, want 25", len(limited))
	}
	_, blocked := ng.Stats()
	if blocked != 1060 {
		t.Errorf("blocked count = %d, want 1060", blocked)
	}
}

func TestProviderDefaultHosts(t *testing.T) {
	tests := []struct {
		name            string
		kind            domain.ProviderKind
		cfg             map[string]string
		wantContains    []string
		wantNotContains []string
		wantEmpty       bool
		wantLAN         bool
	}{
		{
			name:      "local has no network hosts",
			kind:      domain.ProviderLocal,
			cfg:       map[string]string{"root_path": `C:\Data`},
			wantEmpty: true,
			wantLAN:   false,
		},
		{
			name:         "webdav public https",
			kind:         domain.ProviderWebDAV,
			cfg:          map[string]string{"url": "https://webdav.yandex.ru/"},
			wantContains: []string{"webdav.yandex.ru:443"},
			wantLAN:      false,
		},
		{
			name:         "webdav LAN NAS custom port",
			kind:         domain.ProviderWebDAV,
			cfg:          map[string]string{"url": "https://192.168.1.50:5006/dav"},
			wantContains: []string{"192.168.1.50:5006"},
			wantLAN:      true,
		},
		{
			name:         "ftp bare host allows ephemeral PASV ports LAN",
			kind:         domain.ProviderFTP,
			cfg:          map[string]string{"host": "192.168.0.10"},
			wantContains: []string{"192.168.0.10"},
			wantLAN:      true,
		},
		{
			name:         "ftps implicit bare host",
			kind:         domain.ProviderFTPS,
			cfg:          map[string]string{"host": "ftp.example.com", "tls_mode": "implicit"},
			wantContains: []string{"ftp.example.com"},
			wantLAN:      false,
		},
		{
			name:         "ftps explicit bare host",
			kind:         domain.ProviderFTPS,
			cfg:          map[string]string{"host": "ftp.example.com"},
			wantContains: []string{"ftp.example.com"},
			wantLAN:      false,
		},
		{
			name:         "sftp custom port LAN hostname",
			kind:         domain.ProviderSFTP,
			cfg:          map[string]string{"host": "nas.local", "port": "2222"},
			wantContains: []string{"nas.local:2222"},
			wantLAN:      true,
		},
		{
			name:         "s3 AWS default region defaults to path-style",
			kind:         domain.ProviderS3,
			cfg:          map[string]string{"region": "eu-central-1", "bucket": "my-backups"},
			wantContains: []string{"s3.eu-central-1.amazonaws.com:443"},
			wantLAN:      false,
		},
		{
			name:         "s3 AWS virtual-host style when path_style explicitly false",
			kind:         domain.ProviderS3,
			cfg:          map[string]string{"region": "eu-central-1", "bucket": "my-backups", "path_style": "false"},
			wantContains: []string{"s3.eu-central-1.amazonaws.com:443", "my-backups.s3.eu-central-1.amazonaws.com:443"},
			wantLAN:      false,
		},
		{
			name:         "s3 MinIO LAN endpoint_url default path-style",
			kind:         domain.ProviderS3,
			cfg:          map[string]string{"endpoint_url": "http://10.0.0.20:9000", "bucket": "archive"},
			wantContains: []string{"10.0.0.20:9000"},
			wantLAN:      true,
		},
		{
			name: "yadisk default hosts including downloader and scoped storage wildcards",
			kind: domain.ProviderYaDisk,
			cfg:  nil,
			wantContains: []string{
				"cloud-api.yandex.net:443",
				"oauth.yandex.ru:443",
				"downloader.disk.yandex.ru:443",
				"*.disk.yandex.net:443",
				"*.dst.yandex.net:443",
				"*.storage.yandex.net:443",
			},
			wantLAN: false,
		},
		{
			name: "gdrive default hosts include googleusercontent wildcard",
			kind: domain.ProviderGDrive,
			cfg:  nil,
			wantContains: []string{
				"www.googleapis.com:443",
				"oauth2.googleapis.com:443",
				"accounts.google.com:443",
				"*.googleusercontent.com:443",
			},
			wantLAN: false,
		},
		{
			name: "gdrive custom api_base_url upload_base_url token_url LAN isolates from public wildcards",
			kind: domain.ProviderGDrive,
			cfg: map[string]string{
				"api_base_url":    "http://127.0.0.1:19001/drive/v3",
				"upload_base_url": "http://127.0.0.1:19002/upload/drive/v3",
				"token_url":       "https://auth.internal:8443/token",
			},
			wantContains: []string{
				"127.0.0.1:19001",
				"127.0.0.1:19002",
				"auth.internal:8443",
			},
			wantNotContains: []string{
				"www.googleapis.com:443",
				"*.googleusercontent.com:443",
			},
			wantLAN: true,
		},
		{
			name:         "dropbox default hosts",
			kind:         domain.ProviderDropbox,
			cfg:          nil,
			wantContains: []string{"api.dropboxapi.com:443", "content.dropboxapi.com:443", "www.dropbox.com:443"},
			wantLAN:      false,
		},
		{
			name: "dropbox custom api_base_url content_base_url token_url LAN isolates from public hosts",
			kind: domain.ProviderDropbox,
			cfg: map[string]string{
				"api_base_url":     "http://127.0.0.1:19101/2",
				"content_base_url": "http://127.0.0.1:19102/content/2",
				"token_url":        "https://token.local:9443/oauth2/token",
			},
			wantContains: []string{
				"127.0.0.1:19101",
				"127.0.0.1:19102",
				"token.local:9443",
			},
			wantNotContains: []string{
				"api.dropboxapi.com:443",
				"content.dropboxapi.com:443",
			},
			wantLAN: true,
		},
		{
			name:         "webdav explicit allow_lan override false on LAN IP",
			kind:         domain.ProviderWebDAV,
			cfg:          map[string]string{"url": "http://192.168.1.50/dav", "allow_lan": "false"},
			wantContains: []string{"192.168.1.50:80"},
			wantLAN:      false,
		},
		{
			name:         "s3 custom public endpoint_url virtual-host style",
			kind:         domain.ProviderS3,
			cfg:          map[string]string{"endpoint_url": "https://storage.yandexcloud.net", "bucket": "docs", "path_style": "false"},
			wantContains: []string{"storage.yandexcloud.net:443", "docs.storage.yandexcloud.net:443"},
			wantLAN:      false,
		},
		{
			name:            "yadisk custom test base_url LAN isolates from public wildcards",
			kind:            domain.ProviderYaDisk,
			cfg:             map[string]string{"base_url": "http://127.0.0.1:18080"},
			wantContains:    []string{"127.0.0.1:18080"},
			wantNotContains: []string{"cloud-api.yandex.net:443", "downloader.disk.yandex.ru:443", "*.disk.yandex.net:443"},
			wantLAN:         true,
		},
		{
			name:         "smb default port 445 LAN IP",
			kind:         domain.ProviderSMB,
			cfg:          map[string]string{"host": "192.168.1.40"},
			wantContains: []string{"192.168.1.40:445"},
			wantLAN:      true,
		},
		{
			name:         "smb URL scheme defaults to port 445",
			kind:         domain.ProviderSMB,
			cfg:          map[string]string{"url": "smb://192.168.1.41/share"},
			wantContains: []string{"192.168.1.41:445"},
			wantLAN:      true,
		},
		{
			name:         "smb custom port public host with explicit allow_lan",
			kind:         domain.ProviderSMB,
			cfg:          map[string]string{"host": "smb.example.com", "port": "1445", "allow_lan": "true"},
			wantContains: []string{"smb.example.com:1445"},
			wantLAN:      true,
		},
		{
			name:         "smb LAN host explicit allow_lan false",
			kind:         domain.ProviderSMB,
			cfg:          map[string]string{"host": "nas.local", "allow_lan": "false"},
			wantContains: []string{"nas.local:445"},
			wantLAN:      false,
		},
		{
			name: "onedrive default hosts",
			kind: domain.ProviderOneDrive,
			cfg:  nil,
			wantContains: []string{
				"graph.microsoft.com:443",
				"login.microsoftonline.com:443",
				"*.sharepoint.com:443",
				"*.1drv.com:443",
				"*.livefilestore.com:443",
			},
			wantLAN: false,
		},
		{
			name: "onedrive custom api_base_url and token_url LAN isolates from public wildcards",
			kind: domain.ProviderOneDrive,
			cfg: map[string]string{
				"api_base_url": "http://127.0.0.1:19201/v1.0",
				"token_url":    "https://login.internal:8443/token",
			},
			wantContains: []string{
				"127.0.0.1:19201",
				"login.internal:8443",
			},
			wantNotContains: []string{
				"graph.microsoft.com:443",
				"*.sharepoint.com:443",
				"*.livefilestore.com:443",
			},
			wantLAN: true,
		},
		{
			name: "mega default hosts",
			kind: domain.ProviderMega,
			cfg:  nil,
			wantContains: []string{
				"g.api.mega.co.nz:443",
				"*.mega.co.nz:443",
				"*.mega.nz:443",
				"*.userstorage.mega.co.nz:443",
			},
			wantLAN: false,
		},
		{
			name: "mega custom api_url LAN isolates from public wildcards",
			kind: domain.ProviderMega,
			cfg:  map[string]string{"api_url": "http://127.0.0.1:19301"},
			wantContains: []string{
				"127.0.0.1:19301",
			},
			wantNotContains: []string{
				"g.api.mega.co.nz:443",
				"*.userstorage.mega.co.nz:443",
			},
			wantLAN: true,
		},
		{
			name: "b2 default hosts",
			kind: domain.ProviderB2,
			cfg:  nil,
			wantContains: []string{
				"api.backblazeb2.com:443",
				"*.backblazeb2.com:443",
			},
			wantLAN: false,
		},
		{
			name: "b2 custom api_url LAN isolates from public wildcards",
			kind: domain.ProviderB2,
			cfg:  map[string]string{"api_url": "http://127.0.0.1:19401"},
			wantContains: []string{
				"127.0.0.1:19401",
			},
			wantNotContains: []string{
				"api.backblazeb2.com:443",
				"*.backblazeb2.com:443",
			},
			wantLAN: true,
		},
		{
			name: "pcloud default hosts",
			kind: domain.ProviderPCloud,
			cfg:  nil,
			wantContains: []string{
				"api.pcloud.com:443",
				"eapi.pcloud.com:443",
				"*.pcloud.com:443",
			},
			wantLAN: false,
		},
		{
			name: "pcloud custom base_url LAN isolates from public wildcards",
			kind: domain.ProviderPCloud,
			cfg:  map[string]string{"base_url": "http://127.0.0.1:19501"},
			wantContains: []string{
				"127.0.0.1:19501",
			},
			wantNotContains: []string{
				"api.pcloud.com:443",
				"eapi.pcloud.com:443",
				"*.pcloud.com:443",
			},
			wantLAN: true,
		},
		{
			name: "box default hosts",
			kind: domain.ProviderBox,
			cfg:  nil,
			wantContains: []string{
				"api.box.com:443",
				"upload.box.com:443",
				"dl.boxcloud.com:443",
				"*.boxcloud.com:443",
			},
			wantLAN: false,
		},
		{
			name: "box custom api_base_url upload_base_url token_url LAN isolates from public wildcards",
			kind: domain.ProviderBox,
			cfg: map[string]string{
				"api_base_url":    "http://127.0.0.1:19601/2.0",
				"upload_base_url": "http://127.0.0.1:19602/api/2.0",
				"token_url":       "https://auth.box.local:9443/oauth2/token",
			},
			wantContains: []string{
				"127.0.0.1:19601",
				"127.0.0.1:19602",
				"auth.box.local:9443",
			},
			wantNotContains: []string{
				"api.box.com:443",
				"*.boxcloud.com:443",
			},
			wantLAN: true,
		},
		{
			name:         "azureblob account_name default host",
			kind:         domain.ProviderAzureBlob,
			cfg:          map[string]string{"account_name": "MyArchiveAcct"},
			wantContains: []string{"myarchiveacct.blob.core.windows.net:443"},
			wantLAN:      false,
		},
		{
			name:         "azureblob custom endpoint_url LAN emulator",
			kind:         domain.ProviderAzureBlob,
			cfg:          map[string]string{"endpoint_url": "http://127.0.0.1:10000/devstoreaccount1"},
			wantContains: []string{"127.0.0.1:10000"},
			wantLAN:      true,
		},
		{
			name:      "azureblob missing config returns empty",
			kind:      domain.ProviderAzureBlob,
			cfg:       map[string]string{},
			wantEmpty: true,
			wantLAN:   false,
		},
		{
			name:      "azureblob invalid account_name rejected",
			kind:      domain.ProviderAzureBlob,
			cfg:       map[string]string{"account_name": "*.evil"},
			wantEmpty: true,
			wantLAN:   false,
		},
		{
			name: "gcs default hosts",
			kind: domain.ProviderGCS,
			cfg:  nil,
			wantContains: []string{
				"storage.googleapis.com:443",
				"oauth2.googleapis.com:443",
			},
			wantLAN: false,
		},
		{
			name: "gcs custom api_base_url upload_base_url token_url LAN isolates from public hosts",
			kind: domain.ProviderGCS,
			cfg: map[string]string{
				"api_base_url":    "http://127.0.0.1:19701/storage/v1",
				"upload_base_url": "http://127.0.0.1:19702/upload/storage/v1",
				"token_url":       "https://oauth.local:8443/token",
			},
			wantContains: []string{
				"127.0.0.1:19701",
				"127.0.0.1:19702",
				"oauth.local:8443",
			},
			wantNotContains: []string{
				"storage.googleapis.com:443",
				"oauth2.googleapis.com:443",
			},
			wantLAN: true,
		},
		{
			name: "onedrive custom public proxy URL keeps defaults with allowLAN=false",
			kind: domain.ProviderOneDrive,
			cfg: map[string]string{
				"api_base_url": "https://graph-proxy.example.com:8443/v1.0",
			},
			wantContains: []string{
				"graph.microsoft.com:443",
				"*.sharepoint.com:443",
				"graph-proxy.example.com:8443",
			},
			wantLAN: false,
		},
		{
			name:         "seafile public https base_url",
			kind:         domain.ProviderSeafile,
			cfg:          map[string]string{"base_url": "https://seafile.example.com"},
			wantContains: []string{"seafile.example.com:443"},
			wantLAN:      false,
		},
		{
			name:         "seafile LAN custom port base_url",
			kind:         domain.ProviderSeafile,
			cfg:          map[string]string{"base_url": "http://192.168.1.77:8000"},
			wantContains: []string{"192.168.1.77:8000"},
			wantLAN:      true,
		},
		{
			name:      "seafile missing base_url returns empty",
			kind:      domain.ProviderSeafile,
			cfg:       nil,
			wantEmpty: true,
			wantLAN:   false,
		},
		{
			name:         "koofr default app.koofr.net:443",
			kind:         domain.ProviderKoofr,
			cfg:          nil,
			wantContains: []string{"app.koofr.net:443"},
			wantLAN:      false,
		},
		{
			name:         "koofr custom base_url LAN",
			kind:         domain.ProviderKoofr,
			cfg:          map[string]string{"base_url": "http://127.0.0.1:19801"},
			wantContains: []string{"127.0.0.1:19801"},
			wantLAN:      true,
		},
		{
			name:      "crypt inherits underlying endpoint rules",
			kind:      domain.ProviderCrypt,
			cfg:       map[string]string{"base_endpoint_id": "ep-1"},
			wantEmpty: true,
			wantLAN:   false,
		},
		{
			name:      "union meta-wrapper delegates egress to upstream endpoints",
			kind:      domain.ProviderUnion,
			cfg:       map[string]string{"upstream_ids": "ep-1,ep-2", "url": "http://127.0.0.1:8080", "allow_lan": "true"},
			wantEmpty: true,
			wantLAN:   false,
		},
		{
			name:      "compress meta-wrapper delegates egress to base endpoint",
			kind:      domain.ProviderCompress,
			cfg:       map[string]string{"base_endpoint_id": "ep-1", "url": "http://127.0.0.1:8080", "allow_lan": "true"},
			wantEmpty: true,
			wantLAN:   false,
		},
		{
			name:         "swift public auth_url and storage_url",
			kind:         domain.ProviderSwift,
			cfg:          map[string]string{"auth_url": "https://auth.selcdn.ru/v1.0", "storage_url": "https://api.selcdn.ru/v1/SEL_123"},
			wantContains: []string{"auth.selcdn.ru:443", "api.selcdn.ru:443"},
			wantLAN:      false,
		},
		{
			name:         "swift deduplicates identical auth_url and storage_url hosts",
			kind:         domain.ProviderSwift,
			cfg:          map[string]string{"auth_url": "https://swift.example.com/auth/v1.0", "storage_url": "https://swift.example.com/v1/AUTH_1"},
			wantContains: []string{"swift.example.com:443"},
			wantLAN:      false,
		},
		{
			name:         "swift LAN auth_url and storage_url enables allowLAN",
			kind:         domain.ProviderSwift,
			cfg:          map[string]string{"auth_url": "http://192.168.1.20:5000/v3", "storage_url": "http://192.168.1.21:8080/v1/AUTH_1"},
			wantContains: []string{"192.168.1.20:5000", "192.168.1.21:8080"},
			wantLAN:      true,
		},
		{
			name:         "swift public auth_url with explicit allow_lan true",
			kind:         domain.ProviderSwift,
			cfg:          map[string]string{"auth_url": "https://keystone.example.com:5000/v3", "allow_lan": "true"},
			wantContains: []string{"keystone.example.com:5000"},
			wantLAN:      true,
		},
		{
			name:         "swift LAN auth_url with explicit allow_lan false",
			kind:         domain.ProviderSwift,
			cfg:          map[string]string{"auth_url": "http://127.0.0.1:5000/v3", "allow_lan": "false"},
			wantContains: []string{"127.0.0.1:5000"},
			wantLAN:      false,
		},
		{
			name:      "swift missing auth_url and storage_url returns empty even with stray keys",
			kind:      domain.ProviderSwift,
			cfg:       map[string]string{"url": "http://127.0.0.1:8080", "endpoint": "http://192.168.1.10:8080", "allow_lan": "true"},
			wantEmpty: true,
			wantLAN:   false,
		},
		{
			name: "hidrive default hosts",
			kind: domain.ProviderHiDrive,
			cfg:  nil,
			wantContains: []string{
				"api.hidrive.strato.com:443",
				"my.hidrive.com:443",
			},
			wantLAN: false,
		},
		{
			name: "hidrive custom api_base_url and token_url LAN isolates from public hosts",
			kind: domain.ProviderHiDrive,
			cfg: map[string]string{
				"api_base_url": "http://127.0.0.1:19901/2.1",
				"token_url":    "https://auth.hidrive.local:8443/oauth2/token",
			},
			wantContains: []string{
				"127.0.0.1:19901",
				"auth.hidrive.local:8443",
			},
			wantNotContains: []string{
				"api.hidrive.strato.com:443",
				"my.hidrive.com:443",
			},
			wantLAN: true,
		},
		{
			name: "hidrive custom public proxy keeps defaults with allowLAN false",
			kind: domain.ProviderHiDrive,
			cfg: map[string]string{
				"api_base_url": "https://hidrive-proxy.example.com:8443/2.1",
			},
			wantContains: []string{
				"api.hidrive.strato.com:443",
				"my.hidrive.com:443",
				"hidrive-proxy.example.com:8443",
			},
			wantLAN: false,
		},
		{
			name: "opendrive default hosts",
			kind: domain.ProviderOpenDrive,
			cfg:  nil,
			wantContains: []string{
				"dev.opendrive.com:443",
				"*.opendrive.com:443",
			},
			wantLAN: false,
		},
		{
			name: "opendrive custom api_base_url LAN isolates from public wildcards",
			kind: domain.ProviderOpenDrive,
			cfg:  map[string]string{"api_base_url": "http://127.0.0.1:19911/api/v1"},
			wantContains: []string{
				"127.0.0.1:19911",
			},
			wantNotContains: []string{
				"dev.opendrive.com:443",
				"*.opendrive.com:443",
			},
			wantLAN: true,
		},
		{
			name: "opendrive custom public proxy keeps defaults with allowLAN false",
			kind: domain.ProviderOpenDrive,
			cfg:  map[string]string{"api_base_url": "https://od-proxy.example.com/api/v1"},
			wantContains: []string{
				"dev.opendrive.com:443",
				"*.opendrive.com:443",
				"od-proxy.example.com:443",
			},
			wantLAN: false,
		},
		{
			name:         "http public https default port 443",
			kind:         domain.ProviderHTTP,
			cfg:          map[string]string{"url": "https://mirror.example.org/files/"},
			wantContains: []string{"mirror.example.org:443"},
			wantLAN:      false,
		},
		{
			name:         "http public http default port 80",
			kind:         domain.ProviderHTTP,
			cfg:          map[string]string{"url": "http://mirror.example.org/files/"},
			wantContains: []string{"mirror.example.org:80"},
			wantLAN:      false,
		},
		{
			name:         "http LAN custom port",
			kind:         domain.ProviderHTTP,
			cfg:          map[string]string{"url": "http://192.168.1.50:8080/mirror/"},
			wantContains: []string{"192.168.1.50:8080"},
			wantLAN:      true,
		},
		{
			name:         "http LAN explicit allow_lan false",
			kind:         domain.ProviderHTTP,
			cfg:          map[string]string{"url": "http://192.168.1.50/mirror/", "allow_lan": "false"},
			wantContains: []string{"192.168.1.50:80"},
			wantLAN:      false,
		},
		{
			name:         "http public explicit allow_lan true",
			kind:         domain.ProviderHTTP,
			cfg:          map[string]string{"url": "https://mirror.example.org/files/", "allow_lan": "true"},
			wantContains: []string{"mirror.example.org:443"},
			wantLAN:      true,
		},
		{
			name:      "http missing url ignores stray keys",
			kind:      domain.ProviderHTTP,
			cfg:       map[string]string{"base_url": "http://127.0.0.1:8080", "endpoint": "http://192.168.1.50:8080", "allow_lan": "true"},
			wantEmpty: true,
			wantLAN:   false,
		},
		{
			name:      "http rejects non-http scheme",
			kind:      domain.ProviderHTTP,
			cfg:       map[string]string{"url": "ftp://mirror.example.org/files/"},
			wantEmpty: true,
			wantLAN:   false,
		},
		{
			name:      "unknown provider kind returns empty",
			kind:      domain.ProviderKind("unknown"),
			cfg:       nil,
			wantEmpty: true,
			wantLAN:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hosts, allowLAN := ProviderDefaultHosts(tt.kind, tt.cfg)
			if allowLAN != tt.wantLAN {
				t.Errorf("allowLAN = %v, want %v", allowLAN, tt.wantLAN)
			}
			if tt.wantEmpty {
				if len(hosts) != 0 {
					t.Errorf("expected empty hosts, got %v", hosts)
				}
				return
			}
			hostSet := make(map[string]bool, len(hosts))
			for _, h := range hosts {
				hostSet[h] = true
			}
			for _, want := range tt.wantContains {
				if !hostSet[want] {
					t.Errorf("missing expected host %q in %v", want, hosts)
				}
			}
			for _, forbidden := range tt.wantNotContains {
				if hostSet[forbidden] {
					t.Errorf("unexpected forbidden host %q in %v", forbidden, hosts)
				}
			}
		})
	}

	t.Run("stray unused config keys never enable allowLAN or inject hosts on cloud providers", func(t *testing.T) {
		cases := []struct {
			kind domain.ProviderKind
			cfg  map[string]string
		}{
			{domain.ProviderOneDrive, map[string]string{"url": "http://127.0.0.1:1234", "endpoint": "http://192.168.1.50:9000", "base_url": "http://127.0.0.1:1235"}},
			{domain.ProviderB2, map[string]string{"url": "http://127.0.0.1:1234", "endpoint": "http://192.168.1.50:9000", "base_url": "http://127.0.0.1:1235"}},
			{domain.ProviderGCS, map[string]string{"url": "http://127.0.0.1:1234", "endpoint": "http://192.168.1.50:9000", "base_url": "http://127.0.0.1:1235"}},
			{domain.ProviderYaDisk, map[string]string{"url": "http://127.0.0.1:1234", "endpoint": "http://192.168.1.50:9000"}},
			{domain.ProviderGDrive, map[string]string{"url": "http://127.0.0.1:1234", "base_url": "http://127.0.0.1:1235"}},
			{domain.ProviderDropbox, map[string]string{"url": "http://127.0.0.1:1234", "base_url": "http://127.0.0.1:1235"}},
			{domain.ProviderMega, map[string]string{"url": "http://127.0.0.1:1234", "base_url": "http://127.0.0.1:1235"}},
			{domain.ProviderPCloud, map[string]string{"url": "http://127.0.0.1:1234", "api_base_url": "http://127.0.0.1:1235", "token_url": "http://127.0.0.1:1236"}},
			{domain.ProviderBox, map[string]string{"url": "http://127.0.0.1:1234", "base_url": "http://127.0.0.1:1235"}},
			{domain.ProviderHiDrive, map[string]string{"url": "http://127.0.0.1:1234", "base_url": "http://127.0.0.1:1235", "endpoint": "http://192.168.1.50:9000", "allow_lan": "true"}},
			{domain.ProviderOpenDrive, map[string]string{"url": "http://127.0.0.1:1234", "base_url": "http://127.0.0.1:1235", "token_url": "http://127.0.0.1:1236", "allow_lan": "true"}},
			{domain.ProviderSwift, map[string]string{"url": "http://127.0.0.1:1234", "base_url": "http://127.0.0.1:1235", "endpoint": "http://192.168.1.50:9000", "allow_lan": "true"}},
			{domain.ProviderHTTP, map[string]string{"base_url": "http://127.0.0.1:1235", "endpoint": "http://192.168.1.50:9000", "host": "127.0.0.1", "allow_lan": "true"}},
			{domain.ProviderUnion, map[string]string{"url": "http://127.0.0.1:1234", "allow_lan": "true"}},
			{domain.ProviderCompress, map[string]string{"url": "http://127.0.0.1:1234", "allow_lan": "true"}},
			{domain.ProviderOneDrive, map[string]string{"allow_lan": "true"}},
		}
		for _, tc := range cases {
			hosts, allowLAN := ProviderDefaultHosts(tc.kind, tc.cfg)
			if allowLAN {
				t.Errorf("%s with cfg=%v: allowLAN=true, want false", tc.kind, tc.cfg)
			}
			for _, h := range hosts {
				if strings.Contains(h, "127.0.0.1") || strings.Contains(h, "192.168.1.50") {
					t.Errorf("%s with cfg=%v: stray host %q leaked into %v", tc.kind, tc.cfg, h, hosts)
				}
			}
		}
	})

	t.Run("SyncEndpointRules never grants allowLAN to public wildcard patterns", func(t *testing.T) {
		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		ng.SyncEndpointRules("ep-mix", []string{"*.sharepoint.com:443", "*.backblazeb2.com:443", "127.0.0.1:19201", "*.home.local:443"}, true)

		if ok, _, lan := ng.CheckHost("ep-mix", "tenant.sharepoint.com", 443); !ok || lan {
			t.Errorf("tenant.sharepoint.com:443 => ok=%v lan=%v, want ok=true lan=false", ok, lan)
		}
		if ok, _, lan := ng.CheckHost("ep-mix", "f002.backblazeb2.com", 443); !ok || lan {
			t.Errorf("f002.backblazeb2.com:443 => ok=%v lan=%v, want ok=true lan=false", ok, lan)
		}
		if ok, _, lan := ng.CheckHost("ep-mix", "127.0.0.1", 19201); !ok || !lan {
			t.Errorf("127.0.0.1:19201 => ok=%v lan=%v, want ok=true lan=true", ok, lan)
		}
		if ok, _, lan := ng.CheckHost("ep-mix", "nas.home.local", 443); !ok || !lan {
			t.Errorf("nas.home.local:443 => ok=%v lan=%v, want ok=true lan=true", ok, lan)
		}
	})

	t.Run("S3 default path_style does not expose bucket subdomain", func(t *testing.T) {
		hosts, _ := ProviderDefaultHosts(domain.ProviderS3, map[string]string{
			"endpoint_url": "https://storage.yandexcloud.net",
			"bucket":       "docs",
		})
		if len(hosts) != 1 || hosts[0] != "storage.yandexcloud.net:443" {
			t.Fatalf("hosts = %v, want [storage.yandexcloud.net:443]", hosts)
		}
	})

	t.Run("Swift deduplicates identical auth_url and storage_url hosts", func(t *testing.T) {
		hosts, allowLAN := ProviderDefaultHosts(domain.ProviderSwift, map[string]string{
			"auth_url":    "https://swift.example.com/auth/v1.0",
			"storage_url": "https://swift.example.com/v1/AUTH_1",
		})
		if allowLAN {
			t.Fatalf("allowLAN = true, want false")
		}
		if len(hosts) != 1 || hosts[0] != "swift.example.com:443" {
			t.Fatalf("hosts = %v, want [swift.example.com:443]", hosts)
		}
	})

	t.Run("FTP bare host allows ephemeral PASV port while pinning exact host", func(t *testing.T) {
		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		hosts, allowLAN := ProviderDefaultHosts(domain.ProviderFTPS, map[string]string{
			"host":     "ftp.example.com",
			"tls_mode": "explicit",
		})
		ng.SyncEndpointRules("ep-ftp", hosts, allowLAN)

		if ok, _, _ := ng.CheckHost("ep-ftp", "ftp.example.com", 21); !ok {
			t.Fatal("expected control port 21 allowed")
		}
		if ok, _, _ := ng.CheckHost("ep-ftp", "ftp.example.com", 54321); !ok {
			t.Fatal("expected ephemeral PASV data port 54321 allowed on pinned FTP host")
		}
		if ok, _, _ := ng.CheckHost("ep-ftp", "other.example.com", 54321); ok {
			t.Fatal("expected different host on PASV port to be blocked")
		}
	})
}

func TestIsLocalInterfaceIPFailClosed(t *testing.T) {
	orig := listInterfaceAddrs
	listInterfaceAddrs = func() ([]net.Addr, error) {
		return nil, errors.New("simulated interface enumeration failure")
	}
	defer func() { listInterfaceAddrs = orig }()

	shouldBlock := []string{"127.0.0.1", "::1", "10.0.0.5", "192.168.1.10", "fc00::1", "169.254.1.5", "fe80::1"}
	for _, raw := range shouldBlock {
		addr := netip.MustParseAddr(raw)
		if !isLocalInterfaceIP(addr) {
			t.Errorf("isLocalInterfaceIP(%s) = false on error, want true (fail closed)", raw)
		}
	}

	shouldAllow := []string{"93.184.216.34", "2001:4860:4860::8888"}
	for _, raw := range shouldAllow {
		addr := netip.MustParseAddr(raw)
		if isLocalInterfaceIP(addr) {
			t.Errorf("isLocalInterfaceIP(%s) = true on error, want false for public IP", raw)
		}
	}
}

func TestNetGuardIPv6ZoneIDRejected(t *testing.T) {
	t.Run("resolveIPs and checkIPAllowed reject zoned literals and DNS results", func(t *testing.T) {
		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		zonedLiterals := []string{
			"64:ff9b::169.254.169.254%eth0",
			"fd00::1%eth0",
			"fe80::1%eth0",
			"::ffff:169.254.169.254%eth0",
		}
		for _, lit := range zonedLiterals {
			if _, err := ng.resolveIPs(context.Background(), lit); !errors.Is(err, domain.ErrNetGuardBlocked) {
				t.Errorf("resolveIPs(%q) err = %v, want ErrNetGuardBlocked", lit, err)
			}
			addr := netip.MustParseAddr(lit)
			if reason := ng.checkIPAllowed(addr, 80, true); reason == "" {
				t.Errorf("checkIPAllowed(%q, allowLAN=true) allowed zoned IP, want block reason", lit)
			}
		}

		// DNS response carrying a zone ID must also be rejected.
		ng.lookupIP = func(ctx context.Context, h string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("64:ff9b::169.254.169.254"), Zone: "eth0"}}, nil
		}
		if _, err := ng.resolveIPs(context.Background(), "zoned.example.com"); !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Errorf("resolveIPs(zoned DNS) err = %v, want ErrNetGuardBlocked", err)
		}

		// End-to-end DialContext blocks zoned literals even when allowlisted with allowLAN=true.
		ng.SyncEndpointRules("ep-zone", []string{"[64:ff9b::169.254.169.254%eth0]:80", "[fd00::1%eth0]:80"}, true)
		for _, dialAddr := range []string{"[64:ff9b::169.254.169.254%eth0]:80", "[fd00::1%eth0]:80"} {
			conn, err := ng.DialContext(context.Background(), "ep-zone", "tcp", dialAddr)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("DialContext(%q) succeeded, want ErrNetGuardBlocked", dialAddr)
			}
			if !errors.Is(err, domain.ErrNetGuardBlocked) {
				t.Errorf("DialContext(%q) err = %v, want ErrNetGuardBlocked", dialAddr, err)
			}
		}
	})

	t.Run("isSelfAddr and isLocalInterfaceIP strip IPv6 zones", func(t *testing.T) {
		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()

		ng.SetSelfAddr("[fd00::1%eth0]:8787")
		if !ng.isSelfAddr(netip.MustParseAddr("fd00::1%eth0"), 8787) {
			t.Errorf("isSelfAddr(%q) = false, want true", "fd00::1%eth0")
		}
		if !ng.isSelfAddr(netip.MustParseAddr("fd00::1"), 8787) {
			t.Error("isSelfAddr(fd00::1) = false, want true")
		}

		orig := listInterfaceAddrs
		listInterfaceAddrs = func() ([]net.Addr, error) {
			return []net.Addr{
				&net.IPAddr{IP: net.ParseIP("fd00::42")},
			}, nil
		}
		defer func() { listInterfaceAddrs = orig }()

		if !isLocalInterfaceIP(netip.MustParseAddr("fd00::42%eth0")) {
			t.Errorf("isLocalInterfaceIP(%q) = false, want true", "fd00::42%eth0")
		}
	})
}

func TestNetGuardOpenDriveAuditPathRedaction(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{
			in:   "/api/v1/folder/list.json/SECRET_SID_123/folder_0",
			want: "/api/v1/folder/list.json/[REDACTED]/folder_0",
		},
		{
			in:   "/folder/list.json/SECRET_SID_123/0?extra=1",
			want: "/folder/list.json/[REDACTED]/0",
		},
		{
			in:   "/api/v1/file.json/SECRET_SID_456/file_99",
			want: "/api/v1/file.json/[REDACTED]/file_99",
		},
		{
			in:   "/API/V1/FILE.JSON/SECRET_SID_789/file_1#frag",
			want: "/API/V1/FILE.JSON/[REDACTED]/file_1",
		},
		{
			in:   "/api/v1/download/file.json/file_99?session_id=SECRET_QS",
			want: "/api/v1/download/file.json/file_99",
		},
	}
	for _, tc := range cases {
		if got := sanitizeAuditPath(tc.in); got != tc.want {
			t.Errorf("sanitizeAuditPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Verify live HTTP traffic never persists OpenDrive session IDs to network.log, RecentLogs, or SSE bus.
	logPath := filepath.Join(t.TempDir(), "network.log")
	bus := events.NewBus(32)
	subCh, unsub := bus.Subscribe(16, 0)
	defer unsub()

	ng, err := NewNetGuard(logPath, bus)
	if err != nil {
		t.Fatalf("NewNetGuard: %v", err)
	}
	defer ng.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ng.SyncEndpointRules("ep-od", []string{srv.Listener.Addr().String()}, true)
	client := ng.HTTPClient("ep-od", 5*time.Second, nil)

	const sidFolder = "LIVE_OD_SESSION_FOLDER_SECRET"
	const sidFile = "LIVE_OD_SESSION_FILE_SECRET"
	for _, path := range []string{
		"/api/v1/folder/list.json/" + sidFolder + "/0",
		"/api/v1/file.json/" + sidFile + "/file_42",
	} {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		_ = resp.Body.Close()
	}

	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile network.log: %v", err)
	}
	logText := string(rawLog)
	for _, secret := range []string{sidFolder, sidFile} {
		if strings.Contains(logText, secret) {
			t.Fatalf("network.log leaked OpenDrive session_id %q:\n%s", secret, logText)
		}
	}
	if !strings.Contains(logText, "/api/v1/folder/list.json/[REDACTED]/0") ||
		!strings.Contains(logText, "/api/v1/file.json/[REDACTED]/file_42") {
		t.Fatalf("network.log missing redacted OpenDrive paths:\n%s", logText)
	}

	recent := ng.RecentLogs(10, "")
	for _, e := range recent {
		if strings.Contains(e.Path, sidFolder) || strings.Contains(e.Path, sidFile) {
			t.Fatalf("RecentLogs leaked OpenDrive session_id: %+v", e)
		}
	}

	for i := 0; i < 2; i++ {
		select {
		case ev := <-subCh:
			entry, ok := ev.Payload.(domain.NetAuditEntry)
			if !ok {
				t.Fatalf("unexpected bus payload type %T", ev.Payload)
			}
			if strings.Contains(entry.Path, sidFolder) || strings.Contains(entry.Path, sidFile) {
				t.Fatalf("SSE netguard.entry leaked OpenDrive session_id: %+v", entry)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for SSE netguard.entry #%d", i)
		}
	}
}

func TestNetGuardCrossOriginSwiftHeadersAndPost307Redirect(t *testing.T) {
	t.Run("cross-origin redirect strips Swift and API credential headers", func(t *testing.T) {
		var receivedHeaders http.Header
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			receivedHeaders = r.Header.Clone()
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/object", http.StatusFound)
		}))
		defer origin.Close()

		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()
		ng.SyncEndpointRules("ep-swift", []string{
			origin.Listener.Addr().String(),
			target.Listener.Addr().String(),
		}, true)

		sensitive := []string{
			"Authorization",
			"Cookie",
			"Proxy-Authorization",
			"X-Amz-Security-Token",
			"X-Auth-Token",
			"X-Storage-Token",
			"X-Auth-User",
			"X-Auth-Key",
			"X-Subject-Token",
			"X-Api-Key",
		}
		req, err := http.NewRequest(http.MethodGet, origin.URL+"/start", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		for _, h := range sensitive {
			req.Header.Set(h, "SECRET_"+h)
		}
		req.Header.Set("X-Safe-Header", "preserved")

		resp, err := ng.HTTPClient("ep-swift", 5*time.Second, nil).Do(req)
		if err != nil {
			t.Fatalf("cross-origin GET redirect failed: %v", err)
		}
		_ = resp.Body.Close()

		for _, h := range sensitive {
			if got := receivedHeaders.Get(h); got != "" {
				t.Errorf("header %s leaked on cross-origin redirect: got %q", h, got)
			}
		}
		if got := receivedHeaders.Get("X-Safe-Header"); got != "preserved" {
			t.Errorf("X-Safe-Header = %q, want preserved", got)
		}
	})

	t.Run("cross-origin 307 and 308 non-GET/HEAD redirects blocked", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			method string
			code   int
		}{
			{name: "307 POST", method: http.MethodPost, code: http.StatusTemporaryRedirect},
			{name: "308 PUT", method: http.MethodPut, code: http.StatusPermanentRedirect},
			{name: "307 DELETE", method: http.MethodDelete, code: http.StatusTemporaryRedirect},
		} {
			t.Run(tc.name, func(t *testing.T) {
				targetHit := false
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					targetHit = true
					w.WriteHeader(http.StatusOK)
				}))
				defer target.Close()

				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, target.URL+"/steal-body", tc.code)
				}))
				defer origin.Close()

				ng, err := NewNetGuard("", nil)
				if err != nil {
					t.Fatalf("NewNetGuard: %v", err)
				}
				defer ng.Close()
				ng.SyncEndpointRules("ep-307", []string{
					origin.Listener.Addr().String(),
					target.Listener.Addr().String(),
				}, true)

				req, err := http.NewRequest(tc.method, origin.URL+"/login", strings.NewReader(`{"password":"secret"}`))
				if err != nil {
					t.Fatalf("NewRequest: %v", err)
				}
				resp, err := ng.HTTPClient("ep-307", 5*time.Second, nil).Do(req)
				if err == nil {
					_ = resp.Body.Close()
					t.Fatalf("expected cross-origin %s %d redirect to be blocked", tc.method, tc.code)
				}
				if !errors.Is(err, domain.ErrNetGuardBlocked) {
					t.Errorf("err = %v, want ErrNetGuardBlocked", err)
				}
				if targetHit {
					t.Fatal("cross-origin redirect target received replayed non-GET/HEAD request")
				}
			})
		}
	})

	t.Run("same-origin 307 POST and cross-origin 307 HEAD still allowed", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/old" {
				http.Redirect(w, r, srv.URL+"/new", http.StatusTemporaryRedirect)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		headTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Auth-Token") != "" {
				t.Errorf("X-Auth-Token leaked on cross-origin HEAD redirect")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer headTarget.Close()

		headOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, headTarget.URL+"/head", http.StatusTemporaryRedirect)
		}))
		defer headOrigin.Close()

		ng, err := NewNetGuard("", nil)
		if err != nil {
			t.Fatalf("NewNetGuard: %v", err)
		}
		defer ng.Close()
		ng.SyncEndpointRules("ep-ok", []string{
			srv.Listener.Addr().String(),
			headOrigin.Listener.Addr().String(),
			headTarget.Listener.Addr().String(),
		}, true)

		c := ng.HTTPClient("ep-ok", 5*time.Second, nil)
		reqPost, _ := http.NewRequest(http.MethodPost, srv.URL+"/old", strings.NewReader("payload"))
		resp, err := c.Do(reqPost)
		if err != nil {
			t.Fatalf("same-origin 307 POST failed: %v", err)
		}
		_ = resp.Body.Close()

		reqHead, _ := http.NewRequest(http.MethodHead, headOrigin.URL+"/start", nil)
		reqHead.Header.Set("X-Auth-Token", "SECRET_SWIFT_TOKEN")
		resp, err = c.Do(reqHead)
		if err != nil {
			t.Fatalf("cross-origin 307 HEAD failed: %v", err)
		}
		_ = resp.Body.Close()
	})
}

func TestNetGuardSetRulesAndAddRuleEnforceWildcardAllowLANFalse(t *testing.T) {
	ng, err := NewNetGuard("", nil)
	if err != nil {
		t.Fatalf("NewNetGuard: %v", err)
	}
	defer ng.Close()

	ng.SetRules([]domain.NetGuardRule{
		{ID: "r-pub-wild", EndpointID: "ep1", HostPattern: "*.example.com", Ports: []int{443}, AllowLANIP: true, Enabled: true},
		{ID: "r-pub-upper", EndpointID: "ep1", HostPattern: " *.SharePoint.COM. ", Ports: []int{443}, AllowLANIP: true, Enabled: true},
		{ID: "r-pub-tld", EndpointID: "ep1", HostPattern: "*.com", Ports: []int{443}, AllowLANIP: true, Enabled: true},
		{ID: "r-lan-wild", EndpointID: "ep1", HostPattern: "*.home.local", Ports: []int{443}, AllowLANIP: true, Enabled: true},
	})

	if ok, _, lan := ng.CheckHost("ep1", "api.example.com", 443); !ok || lan {
		t.Errorf("SetRules *.example.com => ok=%v lan=%v, want ok=true lan=false", ok, lan)
	}
	if ok, _, lan := ng.CheckHost("ep1", "tenant.sharepoint.com", 443); !ok || lan {
		t.Errorf("SetRules *.SharePoint.COM. => ok=%v lan=%v, want ok=true lan=false", ok, lan)
	}
	if ok, _, lan := ng.CheckHost("ep1", "evil.com", 443); !ok || lan {
		t.Errorf("SetRules *.com => ok=%v lan=%v, want ok=true lan=false", ok, lan)
	}
	if ok, _, lan := ng.CheckHost("ep1", "nas.home.local", 443); !ok || !lan {
		t.Errorf("SetRules *.home.local => ok=%v lan=%v, want ok=true lan=true", ok, lan)
	}

	for _, r := range ng.ListRules() {
		if r.ID == "r-pub-wild" && r.AllowLANIP {
			t.Errorf("ListRules exposed AllowLANIP=true on %+v", r)
		}
	}

	// AddRule insert and in-place replace must enforce the same invariant.
	ng.AddRule(domain.NetGuardRule{ID: "r-add-pub", EndpointID: "ep2", HostPattern: "*.opendrive.com", Ports: []int{443}, AllowLANIP: true, Enabled: true})
	if ok, _, lan := ng.CheckHost("ep2", "dev.opendrive.com", 443); !ok || lan {
		t.Errorf("AddRule *.opendrive.com => ok=%v lan=%v, want ok=true lan=false", ok, lan)
	}

	ng.AddRule(domain.NetGuardRule{ID: "r-add-pub", EndpointID: "ep2", HostPattern: "*.example.org", Ports: []int{443}, AllowLANIP: true, Enabled: true})
	if ok, _, lan := ng.CheckHost("ep2", "sub.example.org", 443); !ok || lan {
		t.Errorf("AddRule replace *.example.org => ok=%v lan=%v, want ok=true lan=false", ok, lan)
	}

	ng.AddRule(domain.NetGuardRule{ID: "r-add-lan", EndpointID: "ep2", HostPattern: "*.lan", Ports: []int{443}, AllowLANIP: true, Enabled: true})
	if ok, _, lan := ng.CheckHost("ep2", "nas.lan", 443); !ok || !lan {
		t.Errorf("AddRule *.lan => ok=%v lan=%v, want ok=true lan=true", ok, lan)
	}
}
