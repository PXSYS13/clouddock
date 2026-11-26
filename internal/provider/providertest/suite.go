package providertest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

// RunContractSuite verifies any StorageProvider implementation against core invariants.
func RunContractSuite(t *testing.T, p provider.StorageProvider) {
	t.Helper()
	ctx := context.Background()

	t.Run("Ping", func(t *testing.T) {
		if err := p.Ping(ctx); err != nil {
			t.Fatalf("Ping() error = %v", err)
		}
	})

	t.Run("PathTraversalRejected", func(t *testing.T) {
		if _, err := p.Stat(ctx, "../escape.txt"); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("Stat(../escape.txt) err = %v; want ErrPathTraversal", err)
		}
		if _, err := p.Put(ctx, "a/../../evil.txt", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("Put traversal err = %v; want ErrPathTraversal", err)
		}
	})

	t.Run("CRUD_ASCII_and_Cyrillic", func(t *testing.T) {
		if err := p.MkdirAll(ctx, "docs/2026"); err != nil {
			t.Fatalf("MkdirAll error = %v", err)
		}

		payload1 := []byte("hello clouddock multi-cloud backup payload 1234567890")
		sum1 := sha256.Sum256(payload1)
		wantHex1 := hex.EncodeToString(sum1[:])
		mod := time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC)

		entry, err := p.Put(ctx, "docs/2026/отчёт.txt", bytes.NewReader(payload1), int64(len(payload1)), provider.PutOptions{
			ModTime:        mod,
			Overwrite:      true,
			ExpectedSHA256: wantHex1,
		})
		if err != nil {
			t.Fatalf("Put cyrillic file error = %v", err)
		}
		if entry.Size != int64(len(payload1)) {
			t.Fatalf("Put size = %d; want %d", entry.Size, len(payload1))
		}

		st, err := p.Stat(ctx, "docs/2026/отчёт.txt")
		if err != nil {
			t.Fatalf("Stat error = %v", err)
		}
		if st.IsDir || st.Size != int64(len(payload1)) {
			t.Fatalf("Stat unexpected: %+v", st)
		}

		rc, _, err := p.Open(ctx, "docs/2026/отчёт.txt", 0)
		if err != nil {
			t.Fatalf("Open error = %v", err)
		}
		gotBytes, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil {
			t.Fatalf("ReadAll error = %v", readErr)
		}
		if !bytes.Equal(gotBytes, payload1) {
			t.Fatalf("downloaded content mismatch: got %q want %q", gotBytes, payload1)
		}

		// List recursive and non-recursive
		top, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
		if err != nil {
			t.Fatalf("List root error = %v", err)
		}
		if len(top) == 0 {
			t.Fatal("List root returned empty")
		}
		all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
		if err != nil {
			t.Fatalf("List recursive error = %v", err)
		}
		found := false
		for _, item := range all {
			if item.Path == "docs/2026/отчёт.txt" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("recursive list missing docs/2026/отчёт.txt; got %+v", all)
		}

		// Overwrite
		payload2 := []byte("updated payload v2")
		if _, err := p.Put(ctx, "docs/2026/отчёт.txt", bytes.NewReader(payload2), int64(len(payload2)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put overwrite error = %v", err)
		}
		rc2, _, err := p.Open(ctx, "docs/2026/отчёт.txt", 0)
		if err != nil {
			t.Fatalf("Open v2 error = %v", err)
		}
		got2, _ := io.ReadAll(rc2)
		_ = rc2.Close()
		if !bytes.Equal(got2, payload2) {
			t.Fatalf("v2 content mismatch: got %q want %q", got2, payload2)
		}

		// Delete & verify ErrNotFound
		if err := p.Delete(ctx, "docs/2026/отчёт.txt", false); err != nil {
			t.Fatalf("Delete error = %v", err)
		}
		if _, err := p.Stat(ctx, "docs/2026/отчёт.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("Stat after delete err = %v; want ErrNotFound", err)
		}
	})

	t.Run("Quota", func(t *testing.T) {
		q, err := p.Quota(ctx)
		if p.Capabilities().SupportsQuota && err != nil {
			t.Fatalf("Quota() error = %v", err)
		}
		if err == nil && q.UsedBytes < 0 {
			t.Fatalf("Quota.UsedBytes = %d; want >= 0", q.UsedBytes)
		}
	})
}
