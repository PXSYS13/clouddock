package api

import (
	"net/http"
	"time"

	"github.com/PXSYS13/clouddock/internal/events"
)

type server struct {
	svc               Service
	bus               *events.Bus
	heartbeatInterval time.Duration
}

// NewHandler constructs the full CloudDock HTTP handler with Go 1.22+ method+path
// routing, SSE streaming, static WebUI fallback, and the defense-in-depth middleware chain:
//
//	PanicRecovery -> SecurityHeaders -> HostAllowlist -> CrossOriginProtection -> (APIGuard on /api/*) -> Mux
func NewHandler(svc Service, bus *events.Bus, staticHandler http.Handler, cfg ServerConfig) http.Handler {
	s := &server{
		svc:               svc,
		bus:               bus,
		heartbeatInterval: cfg.HeartbeatInterval,
	}

	apiMux := http.NewServeMux()
	s.registerAPIRoutes(apiMux)

	rootMux := http.NewServeMux()
	guardedAPI := APIGuardMiddleware(cfg)(apiMux)
	rootMux.Handle("/api/", guardedAPI)
	rootMux.Handle("/api", guardedAPI)
	rootMux.HandleFunc("GET /oauth/callback", s.handleOAuthCallback)

	if staticHandler == nil {
		staticHandler = http.NotFoundHandler()
	}
	rootMux.Handle("/", staticHandler)

	allowedHosts := cfg.AllowedHosts
	if len(allowedHosts) == 0 {
		allowedHosts = []string{"127.0.0.1", "localhost", "[::1]"}
	}

	var handler http.Handler = rootMux
	handler = NewCrossOriginMiddleware()(handler)
	handler = HostAllowlistMiddleware(allowedHosts)(handler)
	handler = SecurityHeadersMiddleware(handler)
	handler = PanicRecoveryMiddleware(handler)
	return handler
}

func (s *server) registerAPIRoutes(mux *http.ServeMux) {
	// Health, Status & SSE
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/status", s.handleStatus)
	mux.HandleFunc("GET /api/v1/dashboard", s.handleStatus)
	mux.HandleFunc("GET /api/v1/events", s.handleEventsSSE)

	// Endpoints (Clouds & NAS)
	mux.HandleFunc("GET /api/v1/endpoints", s.handleListEndpoints)
	mux.HandleFunc("POST /api/v1/endpoints", s.handleCreateEndpoint)
	mux.HandleFunc("PUT /api/v1/endpoints/{id}", s.handleUpdateEndpoint)
	mux.HandleFunc("DELETE /api/v1/endpoints/{id}", s.handleDeleteEndpoint)
	mux.HandleFunc("POST /api/v1/endpoints/{id}/test", s.handleTestEndpoint)
	mux.HandleFunc("POST /api/v1/endpoints/{id}/index", s.handleIndexEndpoint)
	mux.HandleFunc("GET /api/v1/endpoints/{id}/browse", s.handleBrowseEndpoint)
	mux.HandleFunc("POST /api/v1/endpoints/sftp/probe-hostkey", s.handleProbeSFTPHostKey)

	// Local Filesystem (SugarSync drive & folder tree)
	mux.HandleFunc("GET /api/v1/fs/roots", s.handleListFSRoots)
	mux.HandleFunc("GET /api/v1/fs/browse", s.handleBrowseFS)

	// Pinned Folders (SugarSync)
	mux.HandleFunc("GET /api/v1/pinned", s.handleListPinned)
	mux.HandleFunc("POST /api/v1/pinned", s.handleCreatePinned)
	mux.HandleFunc("PUT /api/v1/pinned/{id}", s.handleUpdatePinned)
	mux.HandleFunc("DELETE /api/v1/pinned/{id}", s.handleDeletePinned)
	mux.HandleFunc("POST /api/v1/pinned/{id}/plan", s.handlePlanPinned)
	mux.HandleFunc("POST /api/v1/pinned/{id}/sync", s.handleSyncPinned)

	// Jobs, Runs & Tasks
	mux.HandleFunc("GET /api/v1/jobs", s.handleListJobs)
	mux.HandleFunc("POST /api/v1/jobs", s.handleCreateJob)
	mux.HandleFunc("PUT /api/v1/jobs/{id}", s.handleUpdateJob)
	mux.HandleFunc("DELETE /api/v1/jobs/{id}", s.handleDeleteJob)
	mux.HandleFunc("POST /api/v1/jobs/{id}/plan", s.handlePlanJob)
	mux.HandleFunc("POST /api/v1/jobs/{id}/run", s.handleRunJob)
	mux.HandleFunc("GET /api/v1/runs", s.handleListRuns)
	mux.HandleFunc("GET /api/v1/runs/{id}", s.handleGetRun)
	mux.HandleFunc("GET /api/v1/tasks", s.handleListTasks)
	mux.HandleFunc("POST /api/v1/tasks/{id}/cancel", s.handleCancelTask)

	// 1-Click Backup Operations
	mux.HandleFunc("POST /api/v1/backup/archive-pull", s.handleArchivePull)
	mux.HandleFunc("POST /api/v1/backup/fanout", s.handleFanOut)

	// Multi-Storage Diff
	mux.HandleFunc("POST /api/v1/diff/compute", s.handleComputeDiff)
	mux.HandleFunc("POST /api/v1/diff/apply", s.handleApplyDiff)

	// Cross-Cloud Deduplication
	mux.HandleFunc("POST /api/v1/dedup/scan", s.handleScanDedup)
	mux.HandleFunc("POST /api/v1/dedup/delete-plan", s.handlePlanDedupDelete)
	mux.HandleFunc("POST /api/v1/dedup/delete-execute", s.handleExecuteDedupDelete)

	// Security & NetGuard
	mux.HandleFunc("GET /api/v1/security/status", s.handleGetSecurityStatus)
	mux.HandleFunc("GET /api/v1/security/rules", s.handleListSecurityRules)
	mux.HandleFunc("POST /api/v1/security/rules", s.handleCreateSecurityRule)
	mux.HandleFunc("DELETE /api/v1/security/rules/{id}", s.handleDeleteSecurityRule)
	mux.HandleFunc("GET /api/v1/security/logs", s.handleListSecurityLogs)

	// Presets, Settings & OAuth2 PKCE
	mux.HandleFunc("GET /api/v1/presets", s.handleListPresets)
	mux.HandleFunc("GET /api/v1/settings", s.handleGetSettings)
	mux.HandleFunc("PATCH /api/v1/settings", s.handleUpdateSettings)
	mux.HandleFunc("POST /api/v1/oauth/{kind}/start", s.handleOAuthStart)

	// Cross-Cloud Search, Version Manager & Portable Config Backup
	mux.HandleFunc("GET /api/v1/search", s.handleSearchFiles)
	mux.HandleFunc("GET /api/v1/endpoints/{id}/versions", s.handleListEndpointVersions)
	mux.HandleFunc("POST /api/v1/endpoints/{id}/versions/restore", s.handleRestoreEndpointVersion)
	mux.HandleFunc("POST /api/v1/endpoints/{id}/versions/prune", s.handlePruneEndpointVersions)
	mux.HandleFunc("POST /api/v1/config/export", s.handleExportConfig)
	mux.HandleFunc("POST /api/v1/config/import", s.handleImportConfig)
}
