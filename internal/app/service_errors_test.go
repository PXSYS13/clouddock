package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/api"
	"github.com/PXSYS13/clouddock/internal/app"
	"github.com/PXSYS13/clouddock/internal/config"
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/security"
)

const testBackupPassphrase = "import-validation-passphrase-2026"

func newUnstartedApp(t *testing.T) *app.App {
	t.Helper()
	root := t.TempDir()
	a, err := app.New(config.Config{
		Addr:       "127.0.0.1:0",
		DataDir:    filepath.Join(root, "data"),
		LogDir:     filepath.Join(root, "logs"),
		MaxWorkers: 2,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = a.Shutdown(ctx)
	})
	return a
}

func encryptBundle(t *testing.T, bundle security.ConfigBundle) json.RawMessage {
	t.Helper()
	raw, err := security.EncryptConfigBundle(bundle, testBackupPassphrase)
	if err != nil {
		t.Fatalf("EncryptConfigBundle: %v", err)
	}
	return json.RawMessage(raw)
}

func localEndpoint(id, rootPath string, extra map[string]string) security.ExportedEndpoint {
	cfg := map[string]string{"root_path": rootPath}
	for k, v := range extra {
		cfg[k] = v
	}
	return security.ExportedEndpoint{Endpoint: domain.Endpoint{
		ID:     id,
		Name:   "Local " + id,
		Kind:   domain.ProviderLocal,
		Config: cfg,
	}}
}

func TestImportConfigRejectsInvalidBundles(t *testing.T) {
	a := newUnstartedApp(t)
	ctx := context.Background()
	okRoot := t.TempDir()

	if _, err := a.ImportConfig(ctx, api.ConfigImportRequest{Passphrase: testBackupPassphrase}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("empty bundle err = %v, want ErrInvalidInput", err)
	}
	valid := encryptBundle(t, security.ConfigBundle{FormatVersion: 1})
	if _, err := a.ImportConfig(ctx, api.ConfigImportRequest{Passphrase: "wrong-passphrase-entirely", Bundle: valid}); err == nil {
		t.Fatalf("wrong passphrase must fail")
	}

	tests := []struct {
		name      string
		endpoints []security.ExportedEndpoint
		want      error
	}{
		{
			name:      "invalid endpoint id",
			endpoints: []security.ExportedEndpoint{localEndpoint("bad id", okRoot, nil)},
			want:      domain.ErrInvalidInput,
		},
		{
			name: "missing name",
			endpoints: []security.ExportedEndpoint{{Endpoint: domain.Endpoint{
				ID: "ep-noname", Kind: domain.ProviderLocal, Config: map[string]string{"root_path": okRoot},
			}}},
			want: domain.ErrInvalidInput,
		},
		{
			name: "invalid kind",
			endpoints: []security.ExportedEndpoint{{Endpoint: domain.Endpoint{
				ID: "ep-kind", Name: "Kind", Kind: "floppy",
			}}},
			want: domain.ErrInvalidInput,
		},
		{
			name: "duplicate ids",
			endpoints: []security.ExportedEndpoint{
				localEndpoint("ep-dup", okRoot, nil),
				localEndpoint("ep-dup", okRoot, nil),
			},
			want: domain.ErrInvalidInput,
		},
		{
			name:      "allow_unc forbidden",
			endpoints: []security.ExportedEndpoint{localEndpoint("ep-unc", okRoot, map[string]string{"allow_unc": "true"})},
			want:      domain.ErrPathTraversal,
		},
		{
			name:      "missing root_path",
			endpoints: []security.ExportedEndpoint{localEndpoint("ep-noroot", " ", nil)},
			want:      domain.ErrInvalidInput,
		},
		{
			name:      "unc root_path",
			endpoints: []security.ExportedEndpoint{localEndpoint("ep-uncroot", `\\server\share`, nil)},
			want:      domain.ErrPathTraversal,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bundle := encryptBundle(t, security.ConfigBundle{FormatVersion: 1, Endpoints: tc.endpoints})
			_, err := a.ImportConfig(ctx, api.ConfigImportRequest{Passphrase: testBackupPassphrase, Bundle: bundle})
			if !errors.Is(err, tc.want) {
				t.Fatalf("ImportConfig err = %v, want %v", err, tc.want)
			}
		})
	}

	// None of the rejected bundles may have written anything.
	eps, err := a.ListEndpoints(ctx)
	if err != nil {
		t.Fatalf("ListEndpoints: %v", err)
	}
	if len(eps) != 0 {
		t.Fatalf("rejected imports wrote endpoints: %+v", eps)
	}
}

func TestServiceNotFoundPaths(t *testing.T) {
	a := newUnstartedApp(t)
	ctx := context.Background()

	if _, err := a.TestEndpoint(ctx, "no-such-endpoint"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("TestEndpoint(missing) err = %v, want ErrNotFound", err)
	}
	if err := a.DeleteJob(ctx, "no-such-job"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("DeleteJob(missing) err = %v, want ErrNotFound", err)
	}
	if _, err := a.GetRun(ctx, "no-such-run"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetRun(missing) err = %v, want ErrNotFound", err)
	}
}
