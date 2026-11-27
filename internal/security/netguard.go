package security

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultMaxLogBytes int64 = 10 * 1024 * 1024 // 10 MiB
	maxAuditRingSize         = 1000
	maxRedirects             = 5
)

var (
	_ provider.NetTransport = (*NetGuard)(nil)

	alwaysBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // "This" network (RFC 1122)
		netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 link-local & cloud metadata
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("224.0.0.0/4"),     // IPv4 multicast
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / broadcast
		netip.MustParsePrefix("::/128"),          // IPv6 unspecified
		netip.MustParsePrefix("100::/64"),        // Discard-only
		netip.MustParsePrefix("2001:db8::/32"),   // Documentation
		netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix
		netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix
		netip.MustParsePrefix("fe80::/10"),       // IPv6 link-local
		netip.MustParsePrefix("fec0::/10"),       // Deprecated site-local
		netip.MustParsePrefix("ff00::/8"),        // IPv6 multicast
	}

	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	crossOriginStrippedHeaders = []string{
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

	openDriveSessionPathRE = regexp.MustCompile(`(?i)(/(?:folder/list|file)\.json/)([^/]+)/`)
)

// NetGuard enforces default-deny outbound host/port/IP allowlists, single-lookup
// DNS pinning, SSRF and redirect protections, and JSONL audit logging.
type NetGuard struct {
	mu       sync.RWMutex
	rules    []domain.NetGuardRule
	selfHost string
	selfIP   netip.Addr
	selfPort int

	logMu       sync.Mutex
	logPath     string
	logFile     *os.File
	logSize     int64
	maxLogBytes int64
	ring        []domain.NetAuditEntry
	ringStart   int
	ringCount   int
	closed      bool

	allowedCount atomic.Int64
	blockedCount atomic.Int64

	bus      *events.Bus
	lookupIP func(ctx context.Context, host string) ([]net.IPAddr, error)
	dialer   *net.Dialer
}

// NewNetGuard initializes a default-deny NetGuard with optional JSONL audit log file
// and optional event bus publishing ("netguard.entry").
func NewNetGuard(logPath string, bus *events.Bus) (*NetGuard, error) {
	ng := &NetGuard{
		logPath:     strings.TrimSpace(logPath),
		maxLogBytes: defaultMaxLogBytes,
		ring:        make([]domain.NetAuditEntry, maxAuditRingSize),
		bus:         bus,
		lookupIP:    net.DefaultResolver.LookupIPAddr,
		dialer: &net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		},
	}

	if ng.logPath != "" {
		if err := ng.openLogFileLocked(); err != nil {
			return nil, err
		}
	}

	return ng, nil
}

// Close closes the underlying audit log file if open.
func (g *NetGuard) Close() error {
	g.logMu.Lock()
	defer g.logMu.Unlock()

	g.closed = true
	if g.logFile == nil {
		return nil
	}
	err := g.logFile.Close()
	g.logFile = nil
	return err
}

// SetSelfAddr configures CloudDock's own listening address so outbound requests
// can never target CloudDock itself (self-SSRF protection), even when allowLAN is true.
func (g *NetGuard) SetSelfAddr(addr string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	addr = strings.TrimSpace(addr)
	if addr == "" {
		g.selfHost = ""
		g.selfIP = netip.Addr{}
		g.selfPort = 0
		return
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return
	}

	normHost := normalizeHost(host)
	g.selfHost = normHost
	g.selfPort = port
	if ip, err := netip.ParseAddr(normHost); err == nil {
		g.selfIP = ip.Unmap().WithZone("")
	} else {
		g.selfIP = netip.Addr{}
	}
}

// SetRules replaces the active rule list with a defensive, sanitized copy of rules.
func (g *NetGuard) SetRules(rules []domain.NetGuardRule) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if len(rules) == 0 {
		g.rules = nil
		return
	}
	sanitized := make([]domain.NetGuardRule, len(rules))
	for i := range rules {
		sanitized[i] = sanitizeRule(rules[i])
	}
	g.rules = sanitized
}

// AddRule inserts a sanitized rule or replaces an existing rule sharing the same non-empty ID.
func (g *NetGuard) AddRule(rule domain.NetGuardRule) {
	g.mu.Lock()
	defer g.mu.Unlock()

	cp := sanitizeRule(rule)
	if cp.ID != "" {
		for i := range g.rules {
			if g.rules[i].ID == cp.ID {
				g.rules[i] = cp
				return
			}
		}
	}
	g.rules = append(g.rules, cp)
}

// RemoveRule deletes any rule matching id.
func (g *NetGuard) RemoveRule(id string) {
	if id == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	g.rules = slices.DeleteFunc(g.rules, func(r domain.NetGuardRule) bool {
		return r.ID == id
	})
}

// SyncEndpointRules replaces all rules bound to endpointID with rules parsed from hosts.
func (g *NetGuard) SyncEndpointRules(endpointID string, hosts []string, allowLAN bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	kept := make([]domain.NetGuardRule, 0, len(g.rules)+len(hosts))
	for _, r := range g.rules {
		if r.EndpointID != endpointID {
			kept = append(kept, r)
		}
	}

	now := time.Now().UTC()
	for i, raw := range hosts {
		pattern, ports, ok := parseHostSpec(raw)
		if !ok {
			continue
		}
		ruleAllowLAN := allowLAN
		if ruleAllowLAN && isNonLANWildcard(pattern) {
			ruleAllowLAN = false
		}
		kept = append(kept, domain.NetGuardRule{
			ID:          fmt.Sprintf("ep:%s:%d", endpointID, i),
			EndpointID:  endpointID,
			HostPattern: pattern,
			Ports:       ports,
			AllowLANIP:  ruleAllowLAN,
			Enabled:     true,
			Reason:      "endpoint",
			CreatedAt:   now,
		})
	}
	g.rules = kept
}

// ListRules returns a defensive copy of all configured NetGuard rules.
func (g *NetGuard) ListRules() []domain.NetGuardRule {
	g.mu.RLock()
	defer g.mu.RUnlock()

	return cloneRules(g.rules)
}

// CheckHost evaluates whether (endpointID, host, port) matches an enabled allowlist rule.
// Endpoint-specific rules take precedence over global rules. Default decision is deny.
func (g *NetGuard) CheckHost(endpointID, host string, port int) (allowed bool, rule string, allowLAN bool) {
	normHost := normalizeHost(host)
	if normHost == "" || port <= 0 || port > 65535 {
		return false, "", false
	}

	g.mu.RLock()
	defer g.mu.RUnlock()

	// Check endpoint-specific rules first, then global rules.
	if endpointID != "" {
		for _, r := range g.rules {
			if !r.Enabled || r.EndpointID != endpointID {
				continue
			}
			if ruleMatches(r, normHost, port) {
				return true, r.HostPattern, r.AllowLANIP
			}
		}
	}
	for _, r := range g.rules {
		if !r.Enabled || r.EndpointID != "" {
			continue
		}
		if ruleMatches(r, normHost, port) {
			return true, r.HostPattern, r.AllowLANIP
		}
	}

	return false, "", false
}

// Stats returns cumulative allowed and blocked decision counts.
func (g *NetGuard) Stats() (allowedCount, blockedCount int64) {
	return g.allowedCount.Load(), g.blockedCount.Load()
}

// RecentLogs returns up to limit recent audit entries from the 1000-entry ring buffer,
// optionally filtered by decision ("ALLOW" or "BLOCK", case-insensitive).
func (g *NetGuard) RecentLogs(limit int, decision string) []domain.NetAuditEntry {
	g.logMu.Lock()
	defer g.logMu.Unlock()

	filter := strings.ToUpper(strings.TrimSpace(decision))
	matched := make([]domain.NetAuditEntry, 0, g.ringCount)
	for i := 0; i < g.ringCount; i++ {
		idx := (g.ringStart + i) % len(g.ring)
		entry := g.ring[idx]
		if filter != "" && !strings.EqualFold(entry.Decision, filter) {
			continue
		}
		matched = append(matched, entry)
	}

	if limit > 0 && len(matched) > limit {
		matched = matched[len(matched)-limit:]
	}
	return matched
}

type httpAuditState struct {
	proto  string
	method string
	path   string
	ip     atomic.Value // stores string
	logged atomic.Bool
}

type httpAuditKey struct{}

// DialContext enforces host allowlist, single-lookup DNS pinning, IP class filtering,
// and self-SSRF protection before dialing the pinned IP directly.
func (g *NetGuard) DialContext(ctx context.Context, endpointID, network, addr string) (net.Conn, error) {
	return g.dialContext(ctx, endpointID, network, addr)
}

func (g *NetGuard) dialContext(ctx context.Context, endpointID, network, addr string) (net.Conn, error) {
	start := time.Now()
	audit, _ := ctx.Value(httpAuditKey{}).(*httpAuditState)

	proto := network
	var method, path string
	if audit != nil {
		if audit.proto != "" {
			proto = audit.proto
		}
		method = audit.method
		path = audit.path
	}

	recordBlock := func(host, ip string, port int, rule, reason string) {
		if audit != nil {
			audit.logged.Store(true)
		}
		g.recordEntry(domain.NetAuditEntry{
			Timestamp:  time.Now().UTC(),
			EndpointID: endpointID,
			Proto:      proto,
			Host:       host,
			IP:         ip,
			Port:       port,
			Method:     method,
			Path:       path,
			Decision:   "BLOCK",
			Rule:       rule,
			Reason:     reason,
			DurationMs: time.Since(start).Milliseconds(),
		})
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		recordBlock(addr, "", 0, "", "invalid dial address")
		return nil, fmt.Errorf("%w: invalid address %q: %v", domain.ErrNetGuardBlocked, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		recordBlock(host, "", 0, "", "invalid port")
		return nil, fmt.Errorf("%w: invalid port in %q", domain.ErrNetGuardBlocked, addr)
	}

	normHost := normalizeHost(host)
	allowed, matchedRule, allowLAN := g.CheckHost(endpointID, normHost, port)
	if !allowed {
		recordBlock(normHost, "", port, "", "host not in allowlist")
		return nil, fmt.Errorf("%w: %s:%d not in allowlist", domain.ErrNetGuardBlocked, normHost, port)
	}

	// Single DNS lookup (or direct IP parse) followed by strict IP pinning.
	ips, err := g.resolveIPs(ctx, normHost)
	if err != nil || len(ips) == 0 {
		reason := "dns resolution failed"
		if errors.Is(err, domain.ErrNetGuardBlocked) {
			reason = "IPv6 zone ID blocked"
		}
		recordBlock(normHost, "", port, matchedRule, reason)
		return nil, fmt.Errorf("%w: resolve %s: %v", domain.ErrNetGuardBlocked, normHost, err)
	}

	// Validate every resolved IP before dialing so split DNS responses cannot slip through.
	for _, ip := range ips {
		if reason := g.checkIPAllowed(ip, port, allowLAN); reason != "" {
			recordBlock(normHost, ip.String(), port, matchedRule, reason)
			return nil, fmt.Errorf("%w: %s (%s:%d): %s", domain.ErrNetGuardBlocked, normHost, ip.String(), port, reason)
		}
	}

	var lastErr error
	for _, ip := range ips {
		pinnedAddr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		conn, dialErr := g.dialer.DialContext(ctx, network, pinnedAddr)
		if dialErr != nil {
			lastErr = dialErr
			continue
		}

		if audit != nil {
			audit.ip.Store(ip.String())
		} else {
			g.recordEntry(domain.NetAuditEntry{
				Timestamp:  time.Now().UTC(),
				EndpointID: endpointID,
				Proto:      proto,
				Host:       normHost,
				IP:         ip.String(),
				Port:       port,
				Decision:   "ALLOW",
				Rule:       matchedRule,
				DurationMs: time.Since(start).Milliseconds(),
			})
		}
		return conn, nil
	}

	return nil, fmt.Errorf("dial %s:%d: %w", normHost, port, lastErr)
}

func (g *NetGuard) resolveIPs(ctx context.Context, normHost string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(normHost); err == nil {
		if ip.Zone() != "" {
			return nil, fmt.Errorf("%w: IPv6 zone ID not allowed in %q", domain.ErrNetGuardBlocked, normHost)
		}
		return []netip.Addr{ip.Unmap()}, nil
	}

	resolved, err := g.lookupIP(ctx, normHost)
	if err != nil {
		return nil, err
	}

	ips := make([]netip.Addr, 0, len(resolved))
	for _, r := range resolved {
		if r.Zone != "" {
			return nil, fmt.Errorf("%w: IPv6 zone ID not allowed for %s", domain.ErrNetGuardBlocked, normHost)
		}
		if addr, ok := netip.AddrFromSlice(r.IP); ok {
			if addr.Zone() != "" {
				return nil, fmt.Errorf("%w: IPv6 zone ID not allowed for %s", domain.ErrNetGuardBlocked, normHost)
			}
			ips = append(ips, addr.Unmap())
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses returned for %s", normHost)
	}
	return ips, nil
}

func (g *NetGuard) checkIPAllowed(ip netip.Addr, port int, allowLAN bool) string {
	if ip.Zone() != "" {
		return "IPv6 zone ID blocked"
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return "invalid IP address"
	}
	if g.isSelfAddr(ip, port) {
		return "self-SSRF to CloudDock listener blocked"
	}
	if ip.IsUnspecified() {
		return "unspecified IP blocked"
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return "link-local IP blocked"
	}
	if ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return "multicast IP blocked"
	}
	for _, prefix := range alwaysBlockedPrefixes {
		if prefix.Contains(ip) {
			return "reserved IP range blocked"
		}
	}
	if !allowLAN {
		if ip.IsLoopback() {
			return "loopback IP blocked (allowLAN=false)"
		}
		if ip.IsPrivate() || cgnatPrefix.Contains(ip) {
			return "private/LAN IP blocked (allowLAN=false)"
		}
	}
	return ""
}

func (g *NetGuard) isSelfAddr(ip netip.Addr, port int) bool {
	ip = ip.Unmap().WithZone("")

	g.mu.RLock()
	selfHost := g.selfHost
	selfIP := g.selfIP
	selfPort := g.selfPort
	g.mu.RUnlock()

	if selfPort == 0 || port != selfPort {
		return false
	}
	if selfIP.IsValid() && selfIP.Unmap().WithZone("") == ip {
		return true
	}

	wildcard := selfHost == "" || selfHost == "0.0.0.0" || selfHost == "::"
	if ip.IsLoopback() && (wildcard || selfHost == "localhost" || (selfIP.IsValid() && selfIP.IsLoopback())) {
		return true
	}
	if wildcard && isLocalInterfaceIP(ip) {
		return true
	}
	return false
}

var listInterfaceAddrs = net.InterfaceAddrs

func isLocalInterfaceIP(target netip.Addr) bool {
	t := target.Unmap().WithZone("")
	addrs, err := listInterfaceAddrs()
	if err != nil {
		// Fail closed on interface enumeration error: treat loopback, private,
		// and link-local addresses as potentially local to prevent self-SSRF.
		return t.IsLoopback() || t.IsPrivate() || t.IsLinkLocalUnicast() || t.IsLinkLocalMulticast()
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if parsed, ok := netip.AddrFromSlice(ip); ok && parsed.Unmap().WithZone("") == t {
			return true
		}
	}
	return false
}

// HTTPClient returns an *http.Client whose transport enforces NetGuard host/IP/redirect
// policies, TLS 1.2+ defaults, and sanitized JSONL audit logging.
func (g *NetGuard) HTTPClient(endpointID string, timeout time.Duration, tlsCfg *tls.Config) *http.Client {
	var clonedTLS *tls.Config
	if tlsCfg != nil {
		clonedTLS = tlsCfg.Clone()
	} else {
		clonedTLS = &tls.Config{}
	}
	if clonedTLS.MinVersion == 0 {
		clonedTLS.MinVersion = tls.VersionTLS12
	}

	baseTransport := &http.Transport{
		Proxy: nil, // Never allow env proxies to bypass NetGuard.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return g.dialContext(ctx, endpointID, network, addr)
		},
		TLSClientConfig:       clonedTLS,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	rt := &netGuardRoundTripper{
		guard:      g,
		endpointID: endpointID,
		base:       baseTransport,
	}

	return &http.Client{
		Transport: rt,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return g.checkRedirect(endpointID, req, via)
		},
	}
}

type netGuardRoundTripper struct {
	guard      *NetGuard
	endpointID string
	base       *http.Transport
}

func (rt *netGuardRoundTripper) CloseIdleConnections() {
	rt.base.CloseIdleConnections()
}

func (rt *netGuardRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	start := time.Now()
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("%w: missing request URL", domain.ErrNetGuardBlocked)
	}

	scheme := strings.ToLower(req.URL.Scheme)
	cleanPath := sanitizeAuditPath(req.URL.Path)
	host, port, err := extractURLHostPort(req.URL)
	if err != nil || (scheme != "http" && scheme != "https") {
		rt.guard.recordEntry(domain.NetAuditEntry{
			Timestamp:  time.Now().UTC(),
			EndpointID: rt.endpointID,
			Proto:      scheme,
			Host:       host,
			Port:       port,
			Method:     req.Method,
			Path:       cleanPath,
			Decision:   "BLOCK",
			Reason:     "unsupported URL scheme or host",
			DurationMs: time.Since(start).Milliseconds(),
		})
		return nil, fmt.Errorf("%w: invalid URL %s://%s", domain.ErrNetGuardBlocked, scheme, req.URL.Host)
	}

	allowed, matchedRule, _ := rt.guard.CheckHost(rt.endpointID, host, port)
	if !allowed {
		rt.guard.recordEntry(domain.NetAuditEntry{
			Timestamp:  time.Now().UTC(),
			EndpointID: rt.endpointID,
			Proto:      scheme,
			Host:       host,
			Port:       port,
			Method:     req.Method,
			Path:       cleanPath,
			Decision:   "BLOCK",
			Reason:     "host not in allowlist",
			DurationMs: time.Since(start).Milliseconds(),
		})
		return nil, fmt.Errorf("%w: %s:%d not in allowlist", domain.ErrNetGuardBlocked, host, port)
	}

	audit := &httpAuditState{
		proto:  scheme,
		method: req.Method,
		path:   cleanPath,
	}
	reqWithCtx := req.WithContext(context.WithValue(req.Context(), httpAuditKey{}, audit))

	resp, err := rt.base.RoundTrip(reqWithCtx)
	if !audit.logged.Load() {
		dialedIP, _ := audit.ip.Load().(string)
		rt.guard.recordEntry(domain.NetAuditEntry{
			Timestamp:  time.Now().UTC(),
			EndpointID: rt.endpointID,
			Proto:      scheme,
			Host:       host,
			IP:         dialedIP,
			Port:       port,
			Method:     req.Method,
			Path:       cleanPath,
			Decision:   "ALLOW",
			Rule:       matchedRule,
			DurationMs: time.Since(start).Milliseconds(),
		})
	}
	return resp, err
}

func (g *NetGuard) checkRedirect(endpointID string, req *http.Request, via []*http.Request) error {
	cleanPath := sanitizeAuditPath(req.URL.Path)
	host, port, err := extractURLHostPort(req.URL)
	scheme := strings.ToLower(req.URL.Scheme)

	logRedirectBlock := func(reason string) {
		g.recordEntry(domain.NetAuditEntry{
			Timestamp:  time.Now().UTC(),
			EndpointID: endpointID,
			Proto:      scheme,
			Host:       host,
			Port:       port,
			Method:     req.Method,
			Path:       cleanPath,
			Decision:   "BLOCK",
			Reason:     reason,
		})
	}

	if len(via) > maxRedirects {
		logRedirectBlock("redirect limit exceeded")
		return fmt.Errorf("%w: stopped after %d redirects", domain.ErrNetGuardBlocked, maxRedirects)
	}

	if err != nil || (scheme != "http" && scheme != "https") {
		logRedirectBlock("unsupported redirect scheme or host")
		return fmt.Errorf("%w: redirect to unsupported URL scheme %q", domain.ErrNetGuardBlocked, scheme)
	}

	prev := via[len(via)-1]
	if strings.EqualFold(prev.URL.Scheme, "https") && scheme == "http" {
		logRedirectBlock("HTTPS to HTTP redirect downgrade blocked")
		return fmt.Errorf("%w: HTTPS to HTTP redirect downgrade blocked", domain.ErrNetGuardBlocked)
	}

	allowed, _, _ := g.CheckHost(endpointID, host, port)
	if !allowed {
		logRedirectBlock("redirect target host not in allowlist")
		return fmt.Errorf("%w: redirect to %s:%d not in allowlist", domain.ErrNetGuardBlocked, host, port)
	}

	if !sameOrigin(via[0].URL, req.URL) || !sameOrigin(prev.URL, req.URL) {
		method := req.Method
		if method == "" {
			method = http.MethodGet
		}
		if method != http.MethodGet && method != http.MethodHead {
			logRedirectBlock("cross-origin non-GET/HEAD redirect blocked")
			return fmt.Errorf("%w: cross-origin %s redirect blocked", domain.ErrNetGuardBlocked, method)
		}
		for _, hdr := range crossOriginStrippedHeaders {
			req.Header.Del(hdr)
		}
	}

	return nil
}

func (g *NetGuard) recordEntry(entry domain.NetAuditEntry) {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	entry.Path = sanitizeAuditPath(entry.Path)

	if strings.EqualFold(entry.Decision, "ALLOW") {
		g.allowedCount.Add(1)
	} else {
		g.blockedCount.Add(1)
	}

	g.logMu.Lock()
	g.appendRingLocked(entry)
	if g.logPath != "" && !g.closed {
		g.writeLogEntryLocked(entry)
	}
	g.logMu.Unlock()

	if g.bus != nil {
		g.bus.Publish("netguard.entry", entry)
	}
}

func (g *NetGuard) appendRingLocked(entry domain.NetAuditEntry) {
	if len(g.ring) == 0 {
		g.ring = make([]domain.NetAuditEntry, maxAuditRingSize)
	}
	if g.ringCount < len(g.ring) {
		idx := (g.ringStart + g.ringCount) % len(g.ring)
		g.ring[idx] = entry
		g.ringCount++
		return
	}
	g.ring[g.ringStart] = entry
	g.ringStart = (g.ringStart + 1) % len(g.ring)
}

func (g *NetGuard) openLogFileLocked() error {
	dir := filepath.Dir(g.logPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create network log dir %s: %w", dir, err)
	}

	f, err := os.OpenFile(g.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open network log %s: %w", g.logPath, err)
	}

	var size int64
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	g.logFile = f
	g.logSize = size
	return nil
}

func (g *NetGuard) writeLogEntryLocked(entry domain.NetAuditEntry) {
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')

	if g.logFile == nil {
		if err := g.openLogFileLocked(); err != nil {
			return
		}
	}

	if g.maxLogBytes > 0 && g.logSize+int64(len(line)) > g.maxLogBytes {
		g.rotateLogLocked()
	}

	if g.logFile == nil {
		return
	}
	n, err := g.logFile.Write(line)
	if err == nil {
		g.logSize += int64(n)
	}
}

func (g *NetGuard) rotateLogLocked() {
	if g.logFile != nil {
		_ = g.logFile.Close()
		g.logFile = nil
	}
	backup := g.logPath + ".1"
	_ = os.Remove(backup)
	_ = os.Rename(g.logPath, backup)
	g.logSize = 0
	_ = g.openLogFileLocked()
}

// ProviderDefaultHosts returns the default allowed host:port rules and allowLAN flag
// for the given storage provider kind and endpoint configuration map.
func ProviderDefaultHosts(kind domain.ProviderKind, cfg map[string]string) ([]string, bool) {
	switch kind {
	case domain.ProviderLocal:
		return nil, false

	case domain.ProviderYaDisk:
		return cloudProviderDefaults([]string{
			"cloud-api.yandex.net:443",
			"oauth.yandex.ru:443",
			"downloader.disk.yandex.ru:443",
			"*.disk.yandex.net:443",
			"*.dst.yandex.net:443",
			"*.storage.yandex.net:443",
		}, cfg, "base_url")

	case domain.ProviderGDrive:
		return cloudProviderDefaults([]string{
			"www.googleapis.com:443",
			"oauth2.googleapis.com:443",
			"accounts.google.com:443",
			"*.googleusercontent.com:443",
		}, cfg, "api_base_url", "upload_base_url", "token_url")

	case domain.ProviderDropbox:
		return cloudProviderDefaults([]string{
			"api.dropboxapi.com:443",
			"content.dropboxapi.com:443",
			"www.dropbox.com:443",
		}, cfg, "api_base_url", "content_base_url", "token_url")

	case domain.ProviderOneDrive:
		return cloudProviderDefaults([]string{
			"graph.microsoft.com:443",
			"login.microsoftonline.com:443",
			"*.sharepoint.com:443",
			"*.1drv.com:443",
			"*.livefilestore.com:443",
		}, cfg, "api_base_url", "token_url")

	case domain.ProviderMega:
		return cloudProviderDefaults([]string{
			"g.api.mega.co.nz:443",
			"*.mega.co.nz:443",
			"*.mega.nz:443",
			"*.userstorage.mega.co.nz:443",
		}, cfg, "api_url")

	case domain.ProviderB2:
		return cloudProviderDefaults([]string{
			"api.backblazeb2.com:443",
			"*.backblazeb2.com:443",
		}, cfg, "api_url")

	case domain.ProviderPCloud:
		return cloudProviderDefaults([]string{
			"api.pcloud.com:443",
			"eapi.pcloud.com:443",
			"*.pcloud.com:443",
		}, cfg, "base_url")

	case domain.ProviderBox:
		return cloudProviderDefaults([]string{
			"api.box.com:443",
			"upload.box.com:443",
			"dl.boxcloud.com:443",
			"*.boxcloud.com:443",
		}, cfg, "api_base_url", "upload_base_url", "token_url")

	case domain.ProviderGCS:
		return cloudProviderDefaults([]string{
			"storage.googleapis.com:443",
			"oauth2.googleapis.com:443",
		}, cfg, "api_base_url", "upload_base_url", "token_url")

	case domain.ProviderAzureBlob:
		if rawEndpoint := firstNonEmpty(cfg, "endpoint_url", "endpoint", "url"); rawEndpoint != "" {
			hp, host, ok := normalizeEndpointHostPort(rawEndpoint, "443")
			if !ok {
				return nil, parseOptionalBool(cfg, "allow_lan", false)
			}
			return []string{hp}, parseOptionalBool(cfg, "allow_lan", isLANHost(host))
		}
		accountName := strings.ToLower(firstNonEmpty(cfg, "account_name", "account"))
		if accountName == "" || strings.ContainsAny(accountName, "/*:@ \t\r\n") || strings.Contains(accountName, "..") {
			return nil, parseOptionalBool(cfg, "allow_lan", false)
		}
		host := accountName + ".blob.core.windows.net"
		return []string{net.JoinHostPort(host, "443")}, parseOptionalBool(cfg, "allow_lan", false)

	case domain.ProviderSeafile:
		raw := firstNonEmpty(cfg, "base_url", "url", "endpoint", "host")
		if raw == "" {
			return nil, parseOptionalBool(cfg, "allow_lan", false)
		}
		defaultPort := firstNonEmpty(cfg, "port")
		if defaultPort == "" {
			defaultPort = "443"
		}
		hp, host, ok := normalizeEndpointHostPort(raw, defaultPort)
		if !ok {
			return nil, parseOptionalBool(cfg, "allow_lan", false)
		}
		return []string{hp}, parseOptionalBool(cfg, "allow_lan", isLANHost(host))

	case domain.ProviderKoofr:
		raw := firstNonEmpty(cfg, "base_url", "url", "endpoint", "host")
		if raw == "" {
			return []string{"app.koofr.net:443"}, parseOptionalBool(cfg, "allow_lan", false)
		}
		hp, host, ok := normalizeEndpointHostPort(raw, "443")
		if !ok {
			return nil, parseOptionalBool(cfg, "allow_lan", false)
		}
		return []string{hp}, parseOptionalBool(cfg, "allow_lan", isLANHost(host))

	case domain.ProviderCrypt, domain.ProviderUnion, domain.ProviderCompress:
		return nil, false

	case domain.ProviderSwift:
		var hosts []string
		lanDetected := false
		for _, key := range []string{"auth_url", "storage_url"} {
			if raw := firstNonEmpty(cfg, key); raw != "" {
				if hp, host, ok := normalizeEndpointHostPort(raw, "443"); ok {
					hosts = appendUnique(hosts, hp)
					if isLANHost(host) {
						lanDetected = true
					}
				}
			}
		}
		if len(hosts) == 0 {
			return nil, false
		}
		return hosts, parseOptionalBool(cfg, "allow_lan", lanDetected)

	case domain.ProviderHiDrive:
		return cloudProviderDefaults([]string{
			"api.hidrive.strato.com:443",
			"my.hidrive.com:443",
		}, cfg, "api_base_url", "token_url")

	case domain.ProviderOpenDrive:
		return cloudProviderDefaults([]string{
			"dev.opendrive.com:443",
			"*.opendrive.com:443",
		}, cfg, "api_base_url")

	case domain.ProviderHTTP:
		raw := firstNonEmpty(cfg, "url")
		if raw == "" {
			return nil, false
		}
		if strings.Contains(raw, "://") {
			u, err := url.Parse(raw)
			if err != nil {
				return nil, false
			}
			scheme := strings.ToLower(u.Scheme)
			if scheme != "http" && scheme != "https" {
				return nil, false
			}
		}
		hp, host, ok := normalizeEndpointHostPort(raw, "443")
		if !ok {
			return nil, false
		}
		return []string{hp}, parseOptionalBool(cfg, "allow_lan", isLANHost(host))

	case domain.ProviderWebDAV:
		raw := firstNonEmpty(cfg, "url", "endpoint", "base_url", "host")
		if raw == "" {
			return nil, parseOptionalBool(cfg, "allow_lan", false)
		}
		defaultPort := firstNonEmpty(cfg, "port")
		if defaultPort == "" {
			defaultPort = "443"
		}
		hp, host, ok := normalizeEndpointHostPort(raw, defaultPort)
		if !ok {
			return nil, parseOptionalBool(cfg, "allow_lan", false)
		}
		return []string{hp}, parseOptionalBool(cfg, "allow_lan", isLANHost(host))

	case domain.ProviderFTP:
		return hostOnlyProviderDefaults(cfg, "21")

	case domain.ProviderFTPS:
		defaultPort := "21"
		if strings.EqualFold(strings.TrimSpace(cfg["implicit"]), "true") ||
			strings.EqualFold(strings.TrimSpace(cfg["tls_mode"]), "implicit") {
			defaultPort = "990"
		}
		return hostOnlyProviderDefaults(cfg, defaultPort)

	case domain.ProviderSFTP:
		return hostPortProviderDefaults(cfg, "22")

	case domain.ProviderSMB:
		return hostPortProviderDefaults(cfg, "445")

	case domain.ProviderS3:
		bucket := strings.TrimSpace(cfg["bucket"])
		pathStyle := true
		if rawPS := firstNonEmpty(cfg, "path_style", "use_path_style"); rawPS != "" {
			if b, err := strconv.ParseBool(rawPS); err == nil {
				pathStyle = b
			}
		}
		rawEndpoint := firstNonEmpty(cfg, "endpoint_url", "endpoint", "url")

		var host, port string
		if rawEndpoint != "" {
			hp, h, ok := normalizeEndpointHostPort(rawEndpoint, "443")
			if !ok {
				return nil, parseOptionalBool(cfg, "allow_lan", false)
			}
			_, p, _ := net.SplitHostPort(hp)
			host, port = h, p
		} else {
			region := strings.TrimSpace(cfg["region"])
			if region == "" {
				region = "us-east-1"
			}
			host = fmt.Sprintf("s3.%s.amazonaws.com", region)
			port = "443"
		}

		hosts := []string{net.JoinHostPort(host, port)}
		if bucket != "" && !pathStyle {
			if _, err := netip.ParseAddr(host); err != nil {
				hosts = appendUnique(hosts, net.JoinHostPort(bucket+"."+host, port))
			}
		}
		return hosts, parseOptionalBool(cfg, "allow_lan", isLANHost(host))

	default:
		return nil, false
	}
}

func cloudProviderDefaults(baseHosts []string, cfg map[string]string, customKeys ...string) ([]string, bool) {
	var customHosts []string
	lanDetected := false
	for _, key := range customKeys {
		if custom := firstNonEmpty(cfg, key); custom != "" {
			if hp, host, ok := normalizeEndpointHostPort(custom, "443"); ok {
				customHosts = appendUnique(customHosts, hp)
				if isLANHost(host) {
					lanDetected = true
				}
			}
		}
	}
	if len(customHosts) == 0 {
		// Never enable allowLAN on default public/wildcard cloud hosts.
		return slices.Clone(baseHosts), false
	}
	allowLAN := parseOptionalBool(cfg, "allow_lan", lanDetected)
	if lanDetected || allowLAN {
		// When custom endpoint overrides target a LAN/loopback host (e.g. test/proxy server),
		// return ONLY the custom override host(s) so allowLAN=true is never combined with
		// public wildcard hosts (*.sharepoint.com, *.backblazeb2.com, etc.).
		return customHosts, allowLAN
	}
	hosts := slices.Clone(baseHosts)
	for _, hp := range customHosts {
		hosts = appendUnique(hosts, hp)
	}
	return hosts, false
}

func hostOnlyProviderDefaults(cfg map[string]string, defaultPort string) ([]string, bool) {
	raw := firstNonEmpty(cfg, "host", "endpoint", "url")
	if raw == "" {
		return nil, parseOptionalBool(cfg, "allow_lan", false)
	}
	port := strings.TrimSpace(cfg["port"])
	if port == "" {
		port = defaultPort
	}
	_, host, ok := normalizeEndpointHostPort(raw, port)
	if !ok {
		return nil, parseOptionalBool(cfg, "allow_lan", false)
	}
	return []string{host}, parseOptionalBool(cfg, "allow_lan", isLANHost(host))
}

func hostPortProviderDefaults(cfg map[string]string, defaultPort string) ([]string, bool) {
	raw := firstNonEmpty(cfg, "host", "endpoint", "url")
	if raw == "" {
		return nil, parseOptionalBool(cfg, "allow_lan", false)
	}
	port := strings.TrimSpace(cfg["port"])
	if port == "" {
		port = defaultPort
	}
	hp, host, ok := normalizeEndpointHostPort(raw, port)
	if !ok {
		return nil, parseOptionalBool(cfg, "allow_lan", false)
	}
	return []string{hp}, parseOptionalBool(cfg, "allow_lan", isLANHost(host))
}

func normalizeEndpointHostPort(raw, fallbackPort string) (hostPort, host string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", false
	}

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return "", "", false
		}
		h := normalizeHost(u.Hostname())
		p := u.Port()
		if p == "" {
			switch strings.ToLower(u.Scheme) {
			case "http":
				p = "80"
			case "https":
				p = "443"
			case "ftp":
				p = "21"
			case "ftps":
				p = "990"
			case "sftp", "ssh":
				p = "22"
			case "smb":
				p = "445"
			default:
				p = fallbackPort
			}
		}
		if p == "" {
			return h, h, true
		}
		return net.JoinHostPort(h, p), h, true
	}

	// Strip optional path suffix if caller supplied "nas.local:5006/dav".
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}

	if h, p, err := net.SplitHostPort(s); err == nil {
		h = normalizeHost(h)
		if h == "" || p == "" {
			return "", "", false
		}
		return net.JoinHostPort(h, p), h, true
	}

	h := normalizeHost(s)
	if h == "" {
		return "", "", false
	}
	if fallbackPort == "" {
		return h, h, true
	}
	return net.JoinHostPort(h, fallbackPort), h, true
}

func isLANHost(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") ||
		strings.HasSuffix(h, ".home") || strings.HasSuffix(h, ".internal") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		return ip.IsLoopback() || ip.IsPrivate() || cgnatPrefix.Contains(ip)
	}
	// Single-label hostnames (e.g. "synology", "nas") typically resolve on the local network.
	return !strings.Contains(h, ".")
}

func parseOptionalBool(cfg map[string]string, key string, fallback bool) bool {
	if cfg == nil {
		return fallback
	}
	v := strings.TrimSpace(cfg[key])
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func firstNonEmpty(cfg map[string]string, keys ...string) string {
	if cfg == nil {
		return ""
	}
	for _, k := range keys {
		if v := strings.TrimSpace(cfg[k]); v != "" {
			return v
		}
	}
	return ""
}

func appendUnique(items []string, val string) []string {
	if slices.Contains(items, val) {
		return items
	}
	return append(items, val)
}

func isNonLANWildcard(pattern string) bool {
	norm := normalizeHost(pattern)
	if !strings.HasPrefix(norm, "*.") {
		return false
	}
	suffix := strings.TrimPrefix(norm, "*.")
	if suffix == "" {
		return true
	}
	return !isLANWildcardSuffix(suffix)
}

func isLANWildcardSuffix(suffix string) bool {
	return suffix == "localhost" ||
		suffix == "local" || strings.HasSuffix(suffix, ".local") ||
		suffix == "lan" || strings.HasSuffix(suffix, ".lan") ||
		suffix == "home" || strings.HasSuffix(suffix, ".home") ||
		suffix == "internal" || strings.HasSuffix(suffix, ".internal")
}

func sanitizeRule(r domain.NetGuardRule) domain.NetGuardRule {
	cp := cloneRule(r)
	if cp.AllowLANIP && isNonLANWildcard(cp.HostPattern) {
		cp.AllowLANIP = false
	}
	return cp
}

func cloneRule(r domain.NetGuardRule) domain.NetGuardRule {
	cp := r
	if len(r.Ports) > 0 {
		cp.Ports = slices.Clone(r.Ports)
	} else {
		cp.Ports = nil
	}
	return cp
}

func cloneRules(rules []domain.NetGuardRule) []domain.NetGuardRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]domain.NetGuardRule, len(rules))
	for i := range rules {
		out[i] = cloneRule(rules[i])
	}
	return out
}

func parseHostSpec(raw string) (pattern string, ports []int, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil, false
	}

	if h, pStr, err := net.SplitHostPort(s); err == nil {
		port, err := strconv.Atoi(pStr)
		if err != nil || port <= 0 || port > 65535 {
			return "", nil, false
		}
		h = normalizeHost(h)
		if h == "" {
			return "", nil, false
		}
		return h, []int{port}, true
	}

	h := normalizeHost(s)
	if h == "" {
		return "", nil, false
	}
	return h, nil, true
}

func ruleMatches(r domain.NetGuardRule, normHost string, port int) bool {
	if len(r.Ports) > 0 && !slices.Contains(r.Ports, port) {
		return false
	}
	return matchHostPattern(r.HostPattern, normHost)
}

func matchHostPattern(pattern, host string) bool {
	pattern = normalizeHost(pattern)
	host = normalizeHost(host)
	if pattern == "" || host == "" {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	if pattern == "*" || pattern == "*." {
		return false
	}

	// CIDR range match (for LAN NAS subnets).
	// Reject overly broad prefixes (/0../7 IPv4, /0../31 IPv6) so match-all rules never slip in.
	if strings.Contains(pattern, "/") {
		prefix, err := netip.ParsePrefix(pattern)
		if err != nil {
			return false
		}
		prefixAddr := prefix.Addr()
		if prefixAddr.Is4() && prefix.Bits() < 8 {
			return false
		}
		if prefixAddr.Is4In6() && prefix.Bits() < 104 {
			return false
		}
		if prefixAddr.Is6() && !prefixAddr.Is4In6() && prefix.Bits() < 32 {
			return false
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		return prefix.Contains(addr.Unmap())
	}

	// IP literal match.
	if pAddr, err := netip.ParseAddr(pattern); err == nil {
		hAddr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		return pAddr.Unmap() == hAddr.Unmap()
	}

	// Wildcard subdomain suffix (*.yandex.net matches subdomains only).
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[2:]
		if suffix == "" || strings.Contains(suffix, "*") || strings.HasPrefix(suffix, ".") {
			return false
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return false
		}
		if len(host) <= len(suffix)+1 {
			return false
		}
		return strings.HasSuffix(host, "."+suffix)
	}

	// Reject malformed wildcards such as "*yandex.net" or "a.*.net".
	if strings.Contains(pattern, "*") {
		return false
	}

	return host == pattern
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.ToLower(h)
	h = strings.TrimSuffix(h, ".")
	return h
}

func sanitizeAuditPath(p string) string {
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if strings.IndexByte(p, '.') >= 0 {
		p = openDriveSessionPathRE.ReplaceAllString(p, "${1}[REDACTED]/")
	}
	return p
}

func extractURLHostPort(u *url.URL) (string, int, error) {
	if u == nil || u.Host == "" {
		return "", 0, fmt.Errorf("missing host")
	}
	host := normalizeHost(u.Hostname())
	if host == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	if pStr := u.Port(); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p <= 0 || p > 65535 {
			return host, 0, fmt.Errorf("invalid port %q", pStr)
		}
		return host, p, nil
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return host, 443, nil
	case "http":
		return host, 80, nil
	default:
		return host, 0, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	ah, ap, errA := extractURLHostPort(a)
	bh, bp, errB := extractURLHostPort(b)
	if errA != nil || errB != nil {
		return false
	}
	return ah == bh && ap == bp
}
