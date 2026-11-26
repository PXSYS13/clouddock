package provider

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// NetTransport is satisfied by *security.NetGuard to enforce default-deny egress across all providers.
type NetTransport interface {
	HTTPClient(endpointID string, timeout time.Duration, tlsCfg *tls.Config) *http.Client
	DialContext(ctx context.Context, endpointID, network, addr string) (net.Conn, error)
}

type Capabilities struct {
	SupportsQuota      bool
	SupportsServerMove bool
	SupportsRangeRead  bool
	SupportsSetModTime bool
	SupportsVolumes    bool
	ModTimeGranularity time.Duration
	CaseSensitive      bool
	NativeHashes       []domain.HashAlgo
	ChunkSize          int64
}

type ListOptions struct {
	Recursive bool
	MaxDepth  int
}

type PutOptions struct {
	ModTime        time.Time
	ContentType    string
	ExpectedSHA256 string
	Overwrite      bool
}

type EndpointConfig struct {
	ID       string
	Name     string
	Kind     domain.ProviderKind
	Config   map[string]string
	RootPath string
}

type LocalRoot struct {
	ID         string `json:"id"`
	Path       string `json:"path"`
	Label      string `json:"label"`
	DriveType  string `json:"drive_type"`
	TotalBytes int64  `json:"total_bytes"`
	FreeBytes  int64  `json:"free_bytes"`
}

type StorageProvider interface {
	ID() string
	Kind() domain.ProviderKind
	Capabilities() Capabilities
	AllowedHosts() []string

	Ping(ctx context.Context) error
	Quota(ctx context.Context) (domain.Quota, error)
	Stat(ctx context.Context, relPath string) (domain.Entry, error)
	List(ctx context.Context, dirPath string, opts ListOptions) ([]domain.Entry, error)
	Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error)
	Put(ctx context.Context, relPath string, r io.Reader, size int64, opts PutOptions) (domain.Entry, error)
	MkdirAll(ctx context.Context, dirPath string) error
	Delete(ctx context.Context, relPath string, recursive bool) error
	Move(ctx context.Context, srcPath, dstPath string) error
	Close() error
}

// LocalRootLister is implemented by the local provider to list OS drives/volumes (SugarSync tree).
type LocalRootLister interface {
	ListRoots(ctx context.Context) ([]LocalRoot, error)
}

type Factory func(cfg EndpointConfig, creds domain.EndpointCredentials, transport NetTransport) (StorageProvider, error)
