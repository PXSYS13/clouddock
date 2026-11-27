package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/config"
	"github.com/PXSYS13/clouddock/internal/dedup"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/events"
	"github.com/PXSYS13/clouddock/internal/indexer"
	"github.com/PXSYS13/clouddock/internal/oauth"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/all"
	"github.com/PXSYS13/clouddock/internal/replicator"
	"github.com/PXSYS13/clouddock/internal/scheduler"
	"github.com/PXSYS13/clouddock/internal/security"
	"github.com/PXSYS13/clouddock/internal/store"
	"github.com/PXSYS13/clouddock/internal/syncer"
	"github.com/PXSYS13/clouddock/internal/web"
)

var (
	_ api.Service          = (*App)(nil)
	_ scheduler.TaskRunner = (*App)(nil)
)

// App wires together all CloudDock subsystems: SQLite store, Vault, NetGuard,
// storage provider registry, indexer, syncer, replicator, dedup/diff engine,
// scheduler, fsnotify watcher, task manager, embedded WebUI, and HTTP API server.
type App struct {
	cfg       config.Config
	startedAt time.Time
	bootToken string

	store      *store.Store
	vault      *security.Vault
	bus        *events.Bus
	netguard   *security.NetGuard
	oauthMgr   *oauth.Manager
	bwLimiter  *provider.BandwidthLimiter
	registry   *provider.Registry
	indexer    *indexer.Indexer
	syncer     *syncer.Engine
	replicator *replicator.Engine
	dedup      *dedup.Engine
	taskMgr    *scheduler.TaskManager
	scheduler  *scheduler.Scheduler
	watcher    *scheduler.FolderWatcher

	settingsMu              sync.RWMutex
	preserveVersionsDefault bool

	mu        sync.RWMutex
	started   bool
	closed    bool
	boundAddr string
	listener  net.Listener
	server    *http.Server
	bgCtx     context.Context
	bgCancel  context.CancelFunc
	srvErrCh  chan error
	srvWG     sync.WaitGroup
}

// New initializes CloudDock storage, cryptography, egress controls, engines, and schedulers.
// Call Start or Run to bind the HTTP listener and begin serving traffic.
func New(cfg config.Config) (*App, error) {
	if strings.TrimSpace(cfg.Addr) == "" {
		cfg.Addr = config.DefaultAddr
	}
	if cfg.MaxWorkers <= 0 {
		cfg.MaxWorkers = 4
	}
	if (strings.TrimSpace(cfg.TLSCert) == "") != (strings.TrimSpace(cfg.TLSKey) == "") {
		return nil, fmt.Errorf("%w: both tls_cert and tls_key must be provided together", domain.ErrInvalidInput)
	}

	isLoopback, err := isLoopbackBindAddr(cfg.Addr)
	if err != nil {
		return nil, err
	}
	if !isLoopback && !cfg.LANMode {
		return nil, fmt.Errorf("%w: refusing non-loopback bind address %q without LANMode enabled", domain.ErrInvalidInput, cfg.Addr)
	}

	if cfg.LANMode && strings.TrimSpace(cfg.APIToken) == "" {
		tok, err := security.GenerateRandomToken(32)
		if err != nil {
			return nil, fmt.Errorf("generate LAN API token: %w", err)
		}
		cfg.APIToken = tok
		log.Printf("clouddock: LAN mode enabled without APIToken; generated ephemeral 32-byte API bearer token")
	}

	if err := cfg.EnsureDirs(); err != nil {
		return nil, fmt.Errorf("ensure directories: %w", err)
	}

	bootToken, err := security.GenerateRandomToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate boot token: %w", err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	cleanupStore := true
	defer func() {
		if cleanupStore {
			_ = st.Close()
		}
	}()

	vault, err := security.OpenOrCreateVault(cfg.VaultKeyPath())
	if err != nil {
		return nil, fmt.Errorf("open vault: %w", err)
	}
	cleanupVault := true
	defer func() {
		if cleanupVault {
			vault.Lock()
		}
	}()

	bus := events.NewBus(512)
	ng, err := security.NewNetGuard(cfg.NetLogPath(), bus)
	if err != nil {
		return nil, fmt.Errorf("init netguard: %w", err)
	}
	cleanupNG := true
	defer func() {
		if cleanupNG {
			_ = ng.Close()
		}
	}()

	initCtx, initCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer initCancel()

	if err := loadNetGuardRulesOnStartup(initCtx, st, ng); err != nil {
		return nil, fmt.Errorf("load netguard rules: %w", err)
	}

	bwLimitKBps := cfg.BandwidthLimitKBps
	if bwLimitKBps <= 0 {
		if rawBW, sErr := st.GetSetting(initCtx, settingBandwidthLimitKBps); sErr == nil {
			if parsed, pErr := strconv.Atoi(strings.TrimSpace(rawBW)); pErr == nil && parsed > 0 {
				bwLimitKBps = parsed
			}
		}
	}
	preserveVersions := false
	if rawPV, sErr := st.GetSetting(initCtx, settingPreserveVersions); sErr == nil {
		preserveVersions = strings.EqualFold(strings.TrimSpace(rawPV), "true")
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())

	a := &App{
		cfg:                     cfg,
		startedAt:               time.Now().UTC(),
		bootToken:               bootToken,
		store:                   st,
		vault:                   vault,
		bus:                     bus,
		netguard:                ng,
		oauthMgr:                oauth.NewManager(vault),
		bwLimiter:               provider.NewDynamicBandwidthLimiter(bwLimitKBps),
		preserveVersionsDefault: preserveVersions,
		registry:                all.NewRegistry(),
		indexer:                 indexer.New(st, bus),
		syncer:                  syncer.New(st, bus),
		replicator:              replicator.New(st, bus),
		dedup:                   dedup.New(st, vault, bus),
		taskMgr:                 scheduler.NewTaskManager(bus),
		bgCtx:                   bgCtx,
		bgCancel:                bgCancel,
		srvErrCh:                make(chan error, 1),
	}

	a.scheduler = scheduler.NewScheduler(st, a, bus)
	watcher, err := scheduler.NewFolderWatcher(st, a, bus)
	if err != nil {
		bgCancel()
		return nil, fmt.Errorf("init folder watcher: %w", err)
	}
	a.watcher = watcher

	cleanupStore = false
	cleanupVault = false
	cleanupNG = false
	return a, nil
}

// Start binds the TCP listener, configures exact-port HostAllowlist & NetGuard self-SSRF
// protection, starts the scheduler, folder watcher, and HTTP server in the background,
// and returns immediately once accepting connections.
func (a *App) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return fmt.Errorf("%w: application already shut down", domain.ErrInvalidInput)
	}
	if a.started {
		a.mu.Unlock()
		return nil
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", a.cfg.Addr)
	if err != nil {
		a.mu.Unlock()
		return fmt.Errorf("listen %s: %w", a.cfg.Addr, err)
	}

	boundAddr := ln.Addr().String()
	a.boundAddr = boundAddr
	a.listener = ln
	a.netguard.SetSelfAddr(boundAddr)

	allowedHosts := buildAllowedHosts(boundAddr, a.cfg.LANMode)
	webToken := a.bootToken
	if a.cfg.LANMode {
		webToken = ""
	}
	webHandler := web.NewHandler(webToken)
	httpHandler := api.NewHandler(a, a.bus, webHandler, api.ServerConfig{
		AllowedHosts: allowedHosts,
		BootToken:    webToken,
		LANMode:      a.cfg.LANMode,
		APIToken:     a.cfg.APIToken,
	})

	srv := &http.Server{
		Addr:              boundAddr,
		Handler:           httpHandler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	a.server = srv
	a.started = true
	a.mu.Unlock()

	if err := a.scheduler.Start(a.bgCtx); err != nil {
		_ = ln.Close()
		a.mu.Lock()
		a.started = false
		a.listener = nil
		a.server = nil
		a.mu.Unlock()
		return fmt.Errorf("start scheduler: %w", err)
	}

	if err := a.watcher.Reload(ctx); err != nil {
		a.scheduler.Stop()
		_ = ln.Close()
		a.mu.Lock()
		a.started = false
		a.listener = nil
		a.server = nil
		a.mu.Unlock()
		return fmt.Errorf("reload folder watcher: %w", err)
	}

	a.srvWG.Add(1)
	go func() {
		defer a.srvWG.Done()
		var serveErr error
		if a.cfg.TLSCert != "" && a.cfg.TLSKey != "" {
			serveErr = srv.ServeTLS(ln, a.cfg.TLSCert, a.cfg.TLSKey)
		} else {
			serveErr = srv.Serve(ln)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			select {
			case a.srvErrCh <- serveErr:
			default:
			}
		}
	}()

	return nil
}

// Run starts the application, blocks until ctx is canceled or the HTTP server exits
// with an unexpected error, and then performs a graceful Shutdown.
func (a *App) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := a.Start(ctx); err != nil {
		return err
	}

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-a.srvErrCh:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	shutdownErr := a.Shutdown(shutdownCtx)
	return errors.Join(serveErr, shutdownErr)
}

// Shutdown gracefully stops the HTTP server, folder watcher, and scheduler, waits for
// active background tasks to complete, closes NetGuard and SQLite Store, and locks Vault.
// Safe to call multiple times or even if Start was never called.
func (a *App) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	srv := a.server
	ln := a.listener
	wasStarted := a.started
	a.started = false
	a.server = nil
	a.listener = nil
	a.mu.Unlock()

	var errs []error

	if srv != nil {
		if err := srv.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("shutdown http server: %w", err))
			_ = srv.Close()
		}
	} else if ln != nil {
		_ = ln.Close()
	}
	if wasStarted {
		a.srvWG.Wait()
	}

	if a.watcher != nil {
		if err := a.watcher.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close folder watcher: %w", err))
		}
	}

	if a.scheduler != nil {
		a.scheduler.Stop()
	}

	if a.taskMgr != nil {
		if err := a.taskMgr.WaitAll(ctx); err != nil {
			errs = append(errs, fmt.Errorf("wait active tasks: %w", err))
			if a.bgCancel != nil {
				a.bgCancel()
			}
			for _, active := range a.taskMgr.ListActive() {
				a.taskMgr.Cancel(active.TaskID)
			}
			drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = a.taskMgr.WaitAll(drainCtx)
			drainCancel()
		}
	}

	if a.bgCancel != nil {
		a.bgCancel()
	}

	if a.netguard != nil {
		if err := a.netguard.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close netguard: %w", err))
		}
	}

	if a.store != nil {
		if err := a.store.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close store: %w", err))
		}
	}

	if a.vault != nil {
		a.vault.Lock()
	}

	return errors.Join(errs...)
}

// Addr returns the actual bound host:port once Start has bound the listener
// (or the configured address prior to Start).
func (a *App) Addr() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.boundAddr != "" {
		return a.boundAddr
	}
	return a.cfg.Addr
}

// URL returns the base HTTP or HTTPS URL of the listening CloudDock instance.
func (a *App) URL() string {
	scheme := "http"
	if a.cfg.TLSCert != "" && a.cfg.TLSKey != "" {
		scheme = "https"
	}
	addr := a.Addr()
	if host, port, err := net.SplitHostPort(addr); err == nil {
		cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
		if cleanHost == "" || cleanHost == "0.0.0.0" || cleanHost == "::" {
			addr = net.JoinHostPort("127.0.0.1", port)
		}
	}
	return scheme + "://" + addr
}

// ErrCh returns a channel that receives any fatal HTTP server exit error after Start.
func (a *App) ErrCh() <-chan error {
	return a.srvErrCh
}

// BootToken returns the per-boot 64-character hex CSRF token injected into the WebUI.
func (a *App) BootToken() string {
	return a.bootToken
}

// OAuthManager returns the application's OAuth2 PKCE flow manager.
func (a *App) OAuthManager() *oauth.Manager {
	return a.oauthMgr
}

// BandwidthLimiter returns the shared global transfer rate limiter.
func (a *App) BandwidthLimiter() *provider.BandwidthLimiter {
	return a.bwLimiter
}

// BuildProvider instantiates a configured StorageProvider by endpoint ID (including E2EE crypt wrappers).
func (a *App) BuildProvider(ctx context.Context, endpointID string) (provider.StorageProvider, domain.Endpoint, error) {
	return a.buildProvider(ctx, endpointID)
}

// SupportedProviders returns a sorted list of all supported provider kinds (23 direct + crypt, compress, union).
func (a *App) SupportedProviders() []domain.ProviderKind {
	kinds := a.registry.SupportedKinds()
	for _, meta := range []domain.ProviderKind{domain.ProviderCrypt, domain.ProviderCompress, domain.ProviderUnion} {
		if !slices.Contains(kinds, meta) {
			kinds = append(kinds, meta)
		}
	}
	slices.Sort(kinds)
	return kinds
}

// TriggerJob implements scheduler.TaskRunner, running a scheduled SyncJob and waiting
// until completion so Scheduler's per-job single-flight guard prevents overlaps.
func (a *App) TriggerJob(ctx context.Context, jobID, reason string) error {
	job, err := a.store.GetJob(ctx, jobID)
	if err != nil {
		return err
	}
	if reason == "" {
		reason = "schedule"
	}
	_, done := a.startJobTask(ctx, job, reason)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TriggerPinnedFolder implements scheduler.TaskRunner, executing a SugarSync pinned folder
// sync triggered by fsnotify or cron schedule and waiting until completion.
func (a *App) TriggerPinnedFolder(ctx context.Context, pinnedID string, changedPaths []string) error {
	pf, err := a.store.GetPinnedFolder(ctx, pinnedID)
	if err != nil {
		return err
	}
	reason := "schedule"
	if len(changedPaths) > 0 {
		reason = "watcher"
	}
	_, done := a.startPinnedSyncTask(ctx, pf, "", reason)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func isLoopbackBindAddr(addr string) (bool, error) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false, fmt.Errorf("%w: invalid listen address %q: %v", domain.ErrInvalidInput, addr, err)
	}
	host = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	if host == "" {
		return false, nil
	}
	if strings.EqualFold(host, "localhost") {
		return true, nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false, nil
	}
	return ip.Unmap().IsLoopback(), nil
}

func loadNetGuardRulesOnStartup(ctx context.Context, st *store.Store, ng *security.NetGuard) error {
	savedRules, err := st.ListNetGuardRules(ctx)
	if err != nil {
		return fmt.Errorf("list saved netguard rules: %w", err)
	}
	ng.SetRules(savedRules)

	hasEndpointRule := make(map[string]bool)
	for _, r := range savedRules {
		if r.EndpointID != "" {
			hasEndpointRule[r.EndpointID] = true
		}
	}

	endpoints, err := st.ListEndpoints(ctx)
	if err != nil {
		return fmt.Errorf("list endpoints for netguard sync: %w", err)
	}

	for _, ep := range endpoints {
		if ep.Kind == domain.ProviderLocal || ep.Kind == domain.ProviderCrypt || ep.Kind == domain.ProviderCompress || ep.Kind == domain.ProviderUnion || hasEndpointRule[ep.ID] {
			continue
		}
		defaultHosts, allowLAN := security.ProviderDefaultHosts(ep.Kind, ep.Config)
		hosts := cleanHostList(ep.AllowedHosts)
		if len(hosts) == 0 {
			hosts = defaultHosts
		}
		if len(hosts) == 0 {
			continue
		}
		ngRules := buildEndpointNetGuardRules(ep.ID, hosts, allowLAN, parseExplicitAllowLAN(ep.Config), time.Now().UTC())
		syncEndpointNetGuardRules(ng, ep.ID, ngRules)
	}
	return nil
}

func buildAllowedHosts(boundAddr string, lanMode bool) []string {
	hosts := api.DefaultAllowedHosts(boundAddr, lanMode)
	if !lanMode {
		return hosts
	}

	host, port, err := net.SplitHostPort(boundAddr)
	if err != nil || port == "" || port == "0" {
		return hosts
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		return hosts
	}

	seen := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		seen[h] = struct{}{}
	}
	if ifAddrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifAddrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if parsed, ok := netip.AddrFromSlice(ip); ok {
				parsed = parsed.Unmap()
				if parsed.IsGlobalUnicast() || parsed.IsPrivate() {
					hp := net.JoinHostPort(parsed.String(), port)
					if _, dup := seen[hp]; !dup {
						seen[hp] = struct{}{}
						hosts = append(hosts, hp)
					}
				}
			}
		}
	}
	return hosts
}
