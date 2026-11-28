package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/security"
	"github.com/google/uuid"
)

// --- Security & NetGuard ---

func (a *App) GetSecurityStatus(_ context.Context) (api.SecurityStatusResponse, error) {
	allowed, blocked := a.netguard.Stats()
	rules := a.netguard.ListRules()

	return api.SecurityStatusResponse{
		VaultCipher:   "AES-256-GCM",
		VaultLocked:   !a.vault.IsUnlocked(),
		VaultKeyPath:  a.vault.KeyPath(),
		NetGuardMode:  "Default-Deny",
		RulesCount:    len(rules),
		AllowedCount:  allowed,
		BlockedCount:  blocked,
		TelemetryZero: true,
		LANMode:       a.cfg.LANMode,
		BindAddr:      a.Addr(),
	}, nil
}

func (a *App) ListSecurityRules(ctx context.Context) ([]domain.NetGuardRule, error) {
	return a.store.ListNetGuardRules(ctx)
}

func (a *App) CreateSecurityRule(ctx context.Context, rule domain.NetGuardRule) (domain.NetGuardRule, error) {
	pattern := strings.TrimSpace(rule.HostPattern)
	if pattern == "" || pattern == "*" || pattern == "*." {
		return domain.NetGuardRule{}, fmt.Errorf("%w: invalid host_pattern %q", domain.ErrInvalidInput, rule.HostPattern)
	}

	if len(rule.Ports) == 0 {
		if h, pStr, err := net.SplitHostPort(pattern); err == nil {
			p, pErr := strconv.Atoi(pStr)
			if pErr != nil || p < 1 || p > 65535 {
				return domain.NetGuardRule{}, fmt.Errorf("%w: invalid port in host_pattern %q", domain.ErrInvalidInput, rule.HostPattern)
			}
			pattern = h
			rule.Ports = []int{p}
		}
	}

	for _, p := range rule.Ports {
		if p < 1 || p > 65535 {
			return domain.NetGuardRule{}, fmt.Errorf("%w: invalid port %d", domain.ErrInvalidInput, p)
		}
	}

	rule.HostPattern = strings.ToLower(strings.TrimSuffix(strings.Trim(pattern, "[]"), "."))
	if err := validateNetGuardPattern(rule.HostPattern); err != nil {
		return domain.NetGuardRule{}, err
	}
	if rule.AllowLANIP && strings.HasPrefix(rule.HostPattern, "*.") && !isLANHostPattern(rule.HostPattern) {
		rule.AllowLANIP = false
	}
	if strings.TrimSpace(rule.ID) == "" {
		rule.ID = "rule-" + uuid.NewString()
	}
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now().UTC()
	}

	if err := a.store.SaveNetGuardRule(ctx, rule); err != nil {
		return domain.NetGuardRule{}, err
	}
	a.netguard.AddRule(rule)
	return rule, nil
}

func (a *App) DeleteSecurityRule(ctx context.Context, id string) error {
	if err := a.store.DeleteNetGuardRule(ctx, id); err != nil {
		return err
	}
	a.netguard.RemoveRule(id)
	return nil
}

func (a *App) ListSecurityLogs(_ context.Context, decision string, limit int) ([]domain.NetAuditEntry, error) {
	return a.netguard.RecentLogs(limit, decision), nil
}

func validateNetGuardPattern(raw string) error {
	p := strings.TrimSpace(raw)
	if p == "" || p == "*" || p == "*." {
		return fmt.Errorf("%w: invalid host_pattern %q", domain.ErrInvalidInput, raw)
	}
	for _, r := range p {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("%w: invalid host_pattern %q", domain.ErrInvalidInput, raw)
		}
	}
	host := p
	if h, pStr, err := net.SplitHostPort(p); err == nil {
		port, pErr := strconv.Atoi(pStr)
		if pErr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("%w: invalid port in host_pattern %q", domain.ErrInvalidInput, raw)
		}
		host = h
	}
	if strings.Contains(host, "%") {
		return fmt.Errorf("%w: zoned IPv6 host_pattern %q is not allowed", domain.ErrInvalidInput, raw)
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if host == "" || host == "*" || host == "*." {
		return fmt.Errorf("%w: invalid host_pattern %q", domain.ErrInvalidInput, raw)
	}
	if strings.HasPrefix(host, "*.") {
		rest := strings.TrimPrefix(host, "*.")
		if rest == "" || !strings.Contains(rest, ".") || strings.Contains(rest, "*") || strings.Contains(rest, "/") {
			return fmt.Errorf("%w: overly broad wildcard host_pattern %q", domain.ErrInvalidInput, raw)
		}
		if err := validateHostLabels(rest); err != nil {
			return fmt.Errorf("%w: invalid wildcard host_pattern %q", domain.ErrInvalidInput, raw)
		}
		return nil
	}
	if strings.Contains(host, "*") {
		return fmt.Errorf("%w: invalid wildcard host_pattern %q", domain.ErrInvalidInput, raw)
	}
	if strings.Contains(host, "/") {
		pfx, err := netip.ParsePrefix(host)
		if err != nil || pfx.Addr().Zone() != "" {
			return fmt.Errorf("%w: invalid CIDR host_pattern %q", domain.ErrInvalidInput, raw)
		}
		addr := pfx.Addr()
		minBits := 8
		if addr.Is4In6() {
			minBits = 104
		} else if addr.Is6() {
			minBits = 32
		}
		if pfx.Bits() < minBits {
			return fmt.Errorf("%w: overly broad CIDR host_pattern %q (minimum /%d)", domain.ErrInvalidInput, raw, minBits)
		}
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return fmt.Errorf("%w: zoned IPv6 host_pattern %q is not allowed", domain.ErrInvalidInput, raw)
		}
		return nil
	}
	if strings.ContainsAny(host, ":/\\?#@") || validateHostLabels(host) != nil {
		return fmt.Errorf("%w: invalid host_pattern %q", domain.ErrInvalidInput, raw)
	}
	return nil
}

func validateHostLabels(host string) error {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return domain.ErrInvalidInput
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return domain.ErrInvalidInput
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return domain.ErrInvalidInput
			}
		}
	}
	return nil
}

var appCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

func parseExplicitAllowLAN(cfg map[string]string) bool {
	if cfg == nil {
		return false
	}
	v := strings.TrimSpace(cfg["allow_lan"])
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	return err == nil && b
}

func isLANHostPattern(pattern string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(pattern), "[]"), "."))
	if h == "" {
		return false
	}
	if strings.HasPrefix(h, "*.") {
		suffix := strings.TrimPrefix(h, "*.")
		return suffix == "local" || suffix == "lan" || suffix == "home" || suffix == "internal" ||
			strings.HasSuffix(suffix, ".local") || strings.HasSuffix(suffix, ".lan") ||
			strings.HasSuffix(suffix, ".home") || strings.HasSuffix(suffix, ".internal")
	}
	if strings.Contains(h, "/") {
		pfx, err := netip.ParsePrefix(h)
		if err != nil {
			return false
		}
		ip := pfx.Addr().Unmap()
		return ip.IsLoopback() || ip.IsPrivate() || appCGNATPrefix.Contains(ip)
	}
	if h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") ||
		strings.HasSuffix(h, ".home") || strings.HasSuffix(h, ".internal") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		return ip.IsLoopback() || ip.IsPrivate() || appCGNATPrefix.Contains(ip)
	}
	return !strings.Contains(h, ".")
}

func buildEndpointNetGuardRules(endpointID string, hosts []string, allowLAN, explicitAllowLAN bool, now time.Time) []domain.NetGuardRule {
	if len(hosts) == 0 {
		return nil
	}
	rules := make([]domain.NetGuardRule, 0, len(hosts))
	for i, raw := range hosts {
		pattern, ports, ok := parseEndpointHostSpec(raw)
		if !ok {
			continue
		}
		ruleAllowLAN := false
		if allowLAN {
			if strings.HasPrefix(pattern, "*.") {
				ruleAllowLAN = isLANHostPattern(pattern)
			} else if explicitAllowLAN || isLANHostPattern(pattern) {
				ruleAllowLAN = true
			}
		}
		rules = append(rules, domain.NetGuardRule{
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
	return rules
}

func syncEndpointNetGuardRules(ng *security.NetGuard, endpointID string, rules []domain.NetGuardRule) {
	ng.SyncEndpointRules(endpointID, nil, false)
	for _, r := range rules {
		ng.AddRule(r)
	}
}

func parseEndpointHostSpec(raw string) (pattern string, ports []int, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil, false
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		port, pErr := strconv.Atoi(pStr)
		if pErr != nil || port <= 0 || port > 65535 {
			return "", nil, false
		}
		h = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(h), "[]"), "."))
		if h == "" {
			return "", nil, false
		}
		return h, []int{port}, true
	}
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(s, "[]"), "."))
	if h == "" {
		return "", nil, false
	}
	return h, nil, true
}
