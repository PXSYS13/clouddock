package crypt

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

// fastTestKDF keeps unit/fuzz tests snappy while production Wrap() always uses RFC 9106 parameters.
var fastTestKDF = kdfParams{time: 1, memory: 64, threads: 1}

func mustWrapFast(t testing.TB, base provider.StorageProvider, cfg Config) *Provider {
	t.Helper()
	p, err := wrapWithKDF("crypt-test", base, cfg, fastTestKDF)
	if err != nil {
		t.Fatalf("wrapWithKDF() error = %v", err)
	}
	return p
}

func TestCryptContractSuite_StandardFilenames(t *testing.T) {
	base := providertest.NewMemoryProvider("mem-base", domain.ProviderLocal)
	p := mustWrapFast(t, base, Config{
		Passphrase:         "correct horse battery staple",
		Salt:               "user-vault-salt-01",
		FilenameEncryption: FilenameEncryptionStandard,
	})
	defer p.Close()

	providertest.RunContractSuite(t, p)
}

func TestCryptContractSuite_OffFilenames(t *testing.T) {
	base := providertest.NewMemoryProvider("mem-base", domain.ProviderLocal)
	p := mustWrapFast(t, base, Config{
		Passphrase:         "correct horse battery staple",
		FilenameEncryption: FilenameEncryptionOff,
	})
	defer p.Close()

	providertest.RunContractSuite(t, p)
}

func TestCryptZeroKnowledgeGuarantee(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-zk", domain.ProviderLocal)
	p := mustWrapFast(t, base, Config{
		Passphrase:         "ultra-secret-passphrase-2026",
		Salt:               "unique-salt",
		FilenameEncryption: FilenameEncryptionStandard,
	})
	defer p.Close()

	secretMarker := []byte("TOP_SECRET_CONFIDENTIAL_PAYLOAD_9876543210")
	plainPath := "confidential_folder/passport_отчёт.pdf"

	if _, err := p.Put(ctx, plainPath, bytes.NewReader(secretMarker), int64(len(secretMarker)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	rawEntries, err := base.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("base.List error = %v", err)
	}
	if len(rawEntries) == 0 {
		t.Fatal("expected underlying storage to contain encrypted entries")
	}

	forbiddenNameTokens := []string{"confidential", "folder", "passport", "отчёт", ".pdf"}
	var fileEncPath string
	var firstCiphertext []byte

	for _, entry := range rawEntries {
		for _, tok := range forbiddenNameTokens {
			if strings.Contains(strings.ToLower(entry.Path), tok) || strings.Contains(strings.ToLower(entry.Name), tok) {
				t.Fatalf("plaintext filename leaked into base storage: path=%q name=%q", entry.Path, entry.Name)
			}
		}
		if !entry.IsDir {
			fileEncPath = entry.Path
			rc, _, openErr := base.Open(ctx, entry.Path, 0)
			if openErr != nil {
				t.Fatalf("base.Open error = %v", openErr)
			}
			ct, readErr := io.ReadAll(rc)
			_ = rc.Close()
			if readErr != nil {
				t.Fatalf("read raw ciphertext error = %v", readErr)
			}
			firstCiphertext = ct
			if !bytes.HasPrefix(ct, []byte(HeaderMagic)) {
				t.Fatalf("ciphertext missing CDCRYPT1 header")
			}
			if bytes.Contains(ct, secretMarker) || bytes.Contains(ct, []byte("TOP_SECRET")) {
				t.Fatal("plaintext bytes leaked into underlying ciphertext!")
			}
		}
	}

	// Re-uploading identical plaintext MUST yield completely distinct ciphertext (random fileSalt + baseNonce).
	if _, err := p.Put(ctx, plainPath, bytes.NewReader(secretMarker), int64(len(secretMarker)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("second Put error = %v", err)
	}
	rc2, _, err := base.Open(ctx, fileEncPath, 0)
	if err != nil {
		t.Fatalf("base.Open second error = %v", err)
	}
	secondCiphertext, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if bytes.Equal(firstCiphertext, secondCiphertext) {
		t.Fatal("re-encrypted identical plaintext produced identical ciphertext (nonce/salt reuse!)")
	}
}

func TestCryptSizeMathExact(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-sizes", domain.ProviderLocal)
	p := mustWrapFast(t, base, Config{
		Passphrase:         "size-math-pass",
		FilenameEncryption: FilenameEncryptionOff,
	})
	defer p.Close()

	sizes := []int64{
		0,
		1,
		15,
		16,
		ChunkPlainSize - 1,
		ChunkPlainSize,
		ChunkPlainSize + 1,
		2 * ChunkPlainSize,
		200 * 1024, // 200 KiB
	}

	for _, sz := range sizes {
		payload := make([]byte, sz)
		for i := range payload {
			payload[i] = byte((i * 31) & 0xFF)
		}

		encExpected := EncryptedSize(sz)
		decBack, err := DecryptedSize(encExpected)
		if err != nil {
			t.Fatalf("DecryptedSize(EncryptedSize(%d)=%d) error = %v", sz, encExpected, err)
		}
		if decBack != sz {
			t.Fatalf("size roundtrip mismatch: plain=%d -> enc=%d -> dec=%d", sz, encExpected, decBack)
		}

		fileName := "file.bin"
		entry, err := p.Put(ctx, fileName, bytes.NewReader(payload), sz, provider.PutOptions{Overwrite: true})
		if err != nil {
			t.Fatalf("Put(size=%d) error = %v", sz, err)
		}
		if entry.Size != sz {
			t.Fatalf("Put entry.Size = %d; want %d", entry.Size, sz)
		}

		baseStat, err := base.Stat(ctx, fileName)
		if err != nil {
			t.Fatalf("base.Stat(size=%d) error = %v", sz, err)
		}
		if baseStat.Size != encExpected {
			t.Fatalf("actual encrypted size for plain=%d is %d; want EncryptedSize=%d", sz, baseStat.Size, encExpected)
		}

		cryptStat, err := p.Stat(ctx, fileName)
		if err != nil {
			t.Fatalf("crypt.Stat(size=%d) error = %v", sz, err)
		}
		if cryptStat.Size != sz {
			t.Fatalf("crypt.Stat size = %d; want %d", cryptStat.Size, sz)
		}

		rc, _, err := p.Open(ctx, fileName, 0)
		if err != nil {
			t.Fatalf("Open(size=%d) error = %v", sz, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(size=%d) error = %v", sz, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("roundtrip content mismatch for size=%d", sz)
		}
	}

	// Negative and invalid encrypted sizes.
	if EncryptedSize(-1) != -1 {
		t.Fatalf("EncryptedSize(-1) = %d; want -1", EncryptedSize(-1))
	}
	for _, bad := range []int64{-5, 0, 35, 36, 51, HeaderSize + ChunkEncSize + 1, HeaderSize + ChunkEncSize + TagSize} {
		if _, err := DecryptedSize(bad); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("DecryptedSize(%d) err = %v; want ErrInvalidHeader", bad, err)
		}
	}
}

func TestCryptRangeReadMultiChunk(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-range", domain.ProviderLocal)
	p := mustWrapFast(t, base, Config{
		Passphrase:         "range-passphrase",
		FilenameEncryption: FilenameEncryptionStandard,
	})
	defer p.Close()

	const totalSize = 200 * 1024 // 3 full chunks (192 KiB) + 8 KiB
	payload := make([]byte, totalSize)
	for i := range payload {
		payload[i] = byte((i*17 + i/257) & 0xFF)
	}

	if _, err := p.Put(ctx, "big/archive.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	offsets := []int64{
		0,
		1,
		4096,
		ChunkPlainSize - 1,
		ChunkPlainSize,
		ChunkPlainSize + 1,
		2*ChunkPlainSize - 5,
		2 * ChunkPlainSize,
		2*ChunkPlainSize + 13,
		totalSize - 1,
		totalSize,
		totalSize + 500,
	}

	for _, off := range offsets {
		rc, st, err := p.Open(ctx, "big/archive.bin", off)
		if err != nil {
			t.Fatalf("Open(offset=%d) error = %v", off, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(offset=%d) error = %v", off, err)
		}
		if st.Size != totalSize {
			t.Fatalf("st.Size = %d; want %d", st.Size, totalSize)
		}
		want := []byte{}
		if off < totalSize {
			want = payload[off:]
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("offset=%d mismatch: got %d bytes, want %d bytes", off, len(got), len(want))
		}
	}
}

func TestCryptTamperDetection(t *testing.T) {
	ctx := context.Background()
	const fileName = "tamper.bin"

	// Create a 3-chunk file (140 KiB: chunk 0 = 64 KiB, chunk 1 = 64 KiB, chunk 2 = 12 KiB).
	payload := make([]byte, 2*ChunkPlainSize+12*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read error = %v", err)
	}

	makeVault := func(t *testing.T) (*providertest.MemoryProvider, *Provider, []byte) {
		t.Helper()
		base := providertest.NewMemoryProvider("mem-tamper", domain.ProviderLocal)
		p := mustWrapFast(t, base, Config{
			Passphrase:         "tamper-test-key",
			FilenameEncryption: FilenameEncryptionOff,
		})
		if _, err := p.Put(ctx, fileName, bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		rc, _, err := base.Open(ctx, fileName, 0)
		if err != nil {
			t.Fatalf("base.Open error = %v", err)
		}
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()
		return base, p, raw
	}

	writeRaw := func(t *testing.T, base *providertest.MemoryProvider, raw []byte) {
		t.Helper()
		if _, err := base.Put(ctx, fileName, bytes.NewReader(raw), int64(len(raw)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("base.Put raw error = %v", err)
		}
	}

	assertReadFails := func(t *testing.T, p *Provider) {
		t.Helper()
		rc, _, err := p.Open(ctx, fileName, 0)
		if err != nil {
			return // Failed cleanly on Open (e.g., bad header or invalid encrypted size).
		}
		defer rc.Close()
		_, readErr := io.ReadAll(rc)
		if readErr == nil {
			t.Fatal("expected tampered ciphertext to fail authentication, but read succeeded!")
		}
	}

	t.Run("FlipBitInHeaderMagic", func(t *testing.T) {
		base, p, raw := makeVault(t)
		defer p.Close()
		raw[0] ^= 0x01
		writeRaw(t, base, raw)
		assertReadFails(t, p)
	})

	t.Run("FlipBitInHeaderSalt", func(t *testing.T) {
		base, p, raw := makeVault(t)
		defer p.Close()
		raw[magicSize+3] ^= 0x80
		writeRaw(t, base, raw)
		assertReadFails(t, p)
	})

	t.Run("FlipBitInHeaderNonce", func(t *testing.T) {
		base, p, raw := makeVault(t)
		defer p.Close()
		raw[magicSize+fileSaltSize+5] ^= 0x40
		writeRaw(t, base, raw)
		assertReadFails(t, p)
	})

	t.Run("FlipBitInChunk1", func(t *testing.T) {
		base, p, raw := makeVault(t)
		defer p.Close()
		raw[HeaderSize+ChunkEncSize+100] ^= 0x01
		writeRaw(t, base, raw)
		assertReadFails(t, p)
	})

	t.Run("TruncateFinalChunk", func(t *testing.T) {
		base, p, raw := makeVault(t)
		defer p.Close()
		// Keep header + chunk 0 + chunk 1, drop chunk 2 completely.
		// Size is still a valid DecryptedSize (2*64KiB), so ONLY finalFlag AAD stops this!
		truncated := raw[:HeaderSize+2*ChunkEncSize]
		writeRaw(t, base, truncated)
		assertReadFails(t, p)
	})

	t.Run("SwapChunk0AndChunk1", func(t *testing.T) {
		base, p, raw := makeVault(t)
		defer p.Close()
		swapped := bytes.Clone(raw)
		c0Start := HeaderSize
		c1Start := HeaderSize + ChunkEncSize
		copy(swapped[c0Start:c1Start], raw[c1Start:c1Start+ChunkEncSize])
		copy(swapped[c1Start:c1Start+ChunkEncSize], raw[c0Start:c1Start])
		writeRaw(t, base, swapped)
		assertReadFails(t, p)
	})

	t.Run("AppendExtraBytesAfterFinalChunk", func(t *testing.T) {
		base, p, raw := makeVault(t)
		defer p.Close()
		extended := append(bytes.Clone(raw), bytes.Repeat([]byte{0xFF}, 32)...)
		writeRaw(t, base, extended)
		assertReadFails(t, p)
	})

	t.Run("EmptyFileTruncatedToHeaderOnly", func(t *testing.T) {
		base := providertest.NewMemoryProvider("mem-empty", domain.ProviderLocal)
		p := mustWrapFast(t, base, Config{Passphrase: "k", FilenameEncryption: FilenameEncryptionOff})
		defer p.Close()
		if _, err := p.Put(ctx, fileName, bytes.NewReader(nil), 0, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put empty error = %v", err)
		}
		rc, _, _ := base.Open(ctx, fileName, 0)
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()
		writeRaw(t, base, raw[:HeaderSize])
		assertReadFails(t, p)
	})
}

func TestCryptWrongPassphraseAndSalt(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-wrongpass", domain.ProviderLocal)

	pGood := mustWrapFast(t, base, Config{
		Passphrase:         "alpha-passphrase",
		Salt:               "salt-A",
		FilenameEncryption: FilenameEncryptionOff,
	})
	defer pGood.Close()

	if _, err := pGood.Put(ctx, "secret.txt", bytes.NewReader([]byte("classified")), 10, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Wrong passphrase.
	pWrongPass := mustWrapFast(t, base, Config{
		Passphrase:         "beta-passphrase",
		Salt:               "salt-A",
		FilenameEncryption: FilenameEncryptionOff,
	})
	defer pWrongPass.Close()
	rc, _, err := pWrongPass.Open(ctx, "secret.txt", 0)
	if err == nil {
		_, err = io.ReadAll(rc)
		_ = rc.Close()
	}
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong passphrase err = %v; want ErrAuthFailed", err)
	}

	// Same passphrase, different salt.
	pWrongSalt := mustWrapFast(t, base, Config{
		Passphrase:         "alpha-passphrase",
		Salt:               "salt-B",
		FilenameEncryption: FilenameEncryptionOff,
	})
	defer pWrongSalt.Close()
	rc2, _, err := pWrongSalt.Open(ctx, "secret.txt", 0)
	if err == nil {
		_, err = io.ReadAll(rc2)
		_ = rc2.Close()
	}
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong salt err = %v; want ErrAuthFailed", err)
	}
}

func TestCryptSkipsForeignFilesAndRefusesNonEmptyDelete(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-foreign", domain.ProviderLocal)
	p := mustWrapFast(t, base, Config{
		Passphrase:         "vault-pass",
		FilenameEncryption: FilenameEncryptionStandard,
		RootPrefix:         "vault",
	})
	defer p.Close()

	if _, err := p.Put(ctx, "docs/hello.txt", bytes.NewReader([]byte("valid")), 5, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	// Inject foreign non-crypt files directly into underlying base storage.
	if _, err := base.Put(ctx, "vault/README.txt", bytes.NewReader([]byte("foreign plaintext")), 17, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("base.Put foreign error = %v", err)
	}
	if _, err := base.Put(ctx, "outside/other.txt", bytes.NewReader([]byte("outside")), 7, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("base.Put outside error = %v", err)
	}

	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List error = %v", err)
	}
	if len(all) != 2 || all[0].Path != "docs" || all[1].Path != "docs/hello.txt" {
		t.Fatalf("expected only decrypted entries [docs, docs/hello.txt]; got %+v", all)
	}

	// Delete(dir, recursive=false) MUST fail with domain.ErrInvalidInput even over MemoryProvider!
	if err := p.Delete(ctx, "docs", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty dir, false) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(root) err = %v; want ErrInvalidInput", err)
	}

	// Move encrypted file.
	if err := p.Move(ctx, "docs/hello.txt", "archive/moved.txt"); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	rc, _, err := p.Open(ctx, "archive/moved.txt", 0)
	if err != nil {
		t.Fatalf("Open moved file error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "valid" {
		t.Fatalf("moved content = %q; want valid", got)
	}

	// Recursive delete works.
	if err := p.Delete(ctx, "archive", true); err != nil {
		t.Fatalf("Delete(recursive=true) error = %v", err)
	}
}

func TestCryptCloseZeroizesKeys(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-zeroize", domain.ProviderLocal)
	p := mustWrapFast(t, base, Config{
		Passphrase:         "zeroize-me",
		FilenameEncryption: FilenameEncryptionStandard,
	})

	if err := p.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	for i, b := range p.dataRootKey {
		if b != 0 {
			t.Fatalf("dataRootKey[%d] = %d; want 0 after Close()", i, b)
		}
	}
	for i, b := range p.nameKey {
		if b != 0 {
			t.Fatalf("nameKey[%d] = %d; want 0 after Close()", i, b)
		}
	}
	if _, err := p.Stat(ctx, "a.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Stat after Close() err = %v; want ErrInvalidInput", err)
	}
}

func TestCryptProductionWrapAndStandaloneFactory(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-prod", domain.ProviderLocal)

	// Exercise real production Wrap() with RFC 9106 Argon2id (time=3, mem=64MiB, threads=4).
	p, err := Wrap("crypt-prod", base, Config{
		Passphrase:         "production-strength-passphrase",
		FilenameEncryption: FilenameEncryptionStandard,
	})
	if err != nil {
		t.Fatalf("Wrap() error = %v", err)
	}
	defer p.Close()

	if p.ID() != "crypt-prod" || p.Kind() != domain.ProviderCrypt {
		t.Fatalf("ID/Kind mismatch: %q %q", p.ID(), p.Kind())
	}
	if p.AllowedHosts() != nil {
		t.Fatalf("AllowedHosts() = %v; want nil (delegated to base)", p.AllowedHosts())
	}
	if !p.Capabilities().SupportsRangeRead || p.Capabilities().ChunkSize != ChunkPlainSize {
		t.Fatalf("unexpected capabilities: %+v", p.Capabilities())
	}

	msg := []byte("verified with RFC 9106 Argon2id + HKDF-SHA256 + AES-256-GCM")
	sum := sha256.Sum256(msg)
	ent, err := p.Put(ctx, "prod.txt", bytes.NewReader(msg), int64(len(msg)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: hex.EncodeToString(sum[:]),
	})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if ent.Hashes.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("SHA256 mismatch: %+v", ent.Hashes)
	}

	// ExpectedSHA256 mismatch rejected.
	if _, err := p.Put(ctx, "bad.txt", bytes.NewReader(msg), int64(len(msg)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(bad sha256) err = %v; want ErrInvalidInput", err)
	}

	// Standalone factory error cases + success.
	if _, err := NewStandaloneFactory(nil)(provider.EndpointConfig{}, domain.EndpointCredentials{}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil resolver err = %v; want ErrInvalidInput", err)
	}
	factory := NewStandaloneFactory(func(_ context.Context, id string) (provider.StorageProvider, error) {
		if id == "mem-prod" {
			return base, nil
		}
		return nil, domain.ErrNotFound
	})
	if _, err := factory(provider.EndpointConfig{ID: "c1", Config: map[string]string{}}, domain.EndpointCredentials{Passphrase: "p"}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("missing base_endpoint_id err = %v; want ErrInvalidInput", err)
	}
	wrapped, err := factory(
		provider.EndpointConfig{
			ID:     "c2",
			Kind:   domain.ProviderCrypt,
			Config: map[string]string{"base_endpoint_id": "mem-prod", "filename_encryption": "standard"},
		},
		domain.EndpointCredentials{Passphrase: "production-strength-passphrase"},
		nil,
	)
	if err != nil {
		t.Fatalf("factory() error = %v", err)
	}
	defer wrapped.Close()

	rc, _, err := wrapped.Open(ctx, "prod.txt", 0)
	if err != nil {
		t.Fatalf("factory-wrapped Open error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, msg) {
		t.Fatalf("factory-wrapped roundtrip mismatch: got %q", got)
	}

	// Constructor validation errors.
	if _, err := Wrap("x", nil, Config{Passphrase: "p"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Wrap(nil base) err = %v; want ErrInvalidInput", err)
	}
	if _, err := Wrap("x", base, Config{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Wrap(empty pass) err = %v; want ErrInvalidInput", err)
	}
	if _, err := Wrap("x", base, Config{Passphrase: "p", FilenameEncryption: "invalid"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Wrap(bad mode) err = %v; want ErrInvalidInput", err)
	}
	if _, err := Wrap("x", base, Config{Passphrase: "p", RootPrefix: "../escape"}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Wrap(bad prefix) err = %v; want ErrPathTraversal", err)
	}
}

func FuzzCryptRoundTrip(f *testing.F) {
	f.Add([]byte{}, uint32(0), "empty.bin")
	f.Add([]byte("a"), uint32(0), "a.txt")
	f.Add([]byte("hello world"), uint32(5), "отчёт.txt")
	f.Add(bytes.Repeat([]byte("X"), ChunkPlainSize-1), uint32(100), "edge_minus1.bin")
	f.Add(bytes.Repeat([]byte("Y"), ChunkPlainSize), uint32(ChunkPlainSize/2), "edge_exact.bin")
	f.Add(bytes.Repeat([]byte("Z"), ChunkPlainSize+1), uint32(ChunkPlainSize), "edge_plus1.bin")

	base := providertest.NewMemoryProvider("mem-fuzz", domain.ProviderLocal)
	p, err := wrapWithKDF("crypt-fuzz", base, Config{
		Passphrase:         "fuzz-passphrase",
		FilenameEncryption: FilenameEncryptionStandard,
	}, fastTestKDF)
	if err != nil {
		f.Fatalf("wrapWithKDF error = %v", err)
	}

	f.Fuzz(func(t *testing.T, payload []byte, rawOffset uint32, rawName string) {
		ctx := context.Background()
		name := "fuzz.bin"
		if validated, vErr := provider.ValidateRelPath(rawName); vErr == nil && validated != "" && !strings.ContainsRune(validated, '/') && len(validated) <= 100 {
			name = validated
		}

		if _, err := p.Put(ctx, name, bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%q, len=%d) error = %v", name, len(payload), err)
		}

		st, err := p.Stat(ctx, name)
		if err != nil {
			t.Fatalf("Stat(%q) error = %v", name, err)
		}
		if st.Size != int64(len(payload)) {
			t.Fatalf("Stat size = %d; want %d", st.Size, len(payload))
		}

		// Full read check.
		rc, _, err := p.Open(ctx, name, 0)
		if err != nil {
			t.Fatalf("Open(%q, 0) error = %v", name, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(%q) error = %v", name, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("full roundtrip mismatch for len=%d", len(payload))
		}

		// Offset read check.
		var offset int64
		if len(payload) > 0 {
			offset = int64(rawOffset) % int64(len(payload)+1)
		}
		rcOff, _, err := p.Open(ctx, name, offset)
		if err != nil {
			t.Fatalf("Open(%q, %d) error = %v", name, offset, err)
		}
		gotOff, err := io.ReadAll(rcOff)
		_ = rcOff.Close()
		if err != nil {
			t.Fatalf("ReadAll(%q, %d) error = %v", name, offset, err)
		}
		if !bytes.Equal(gotOff, payload[offset:]) {
			t.Fatalf("offset=%d mismatch for len=%d", offset, len(payload))
		}

		_ = p.Delete(ctx, name, false)
	})
}

func BenchmarkCryptEncryptDecrypt(b *testing.B) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-bench", domain.ProviderLocal)
	p := mustWrapFast(b, base, Config{
		Passphrase:         "bench-passphrase",
		FilenameEncryption: FilenameEncryptionStandard,
	})
	defer p.Close()

	payload := make([]byte, 1<<20) // 1 MiB
	if _, err := rand.Read(payload); err != nil {
		b.Fatalf("rand.Read error = %v", err)
	}

	b.SetBytes(int64(len(payload)) * 2) // 1 MiB encrypt + 1 MiB decrypt per iteration
	b.ResetTimer()
	for b.Loop() {
		if _, err := p.Put(ctx, "bench.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
			b.Fatalf("Put error = %v", err)
		}
		rc, _, err := p.Open(ctx, "bench.bin", 0)
		if err != nil {
			b.Fatalf("Open error = %v", err)
		}
		if _, err := io.Copy(io.Discard, rc); err != nil {
			_ = rc.Close()
			b.Fatalf("Read error = %v", err)
		}
		_ = rc.Close()
	}
}

// --- Audit Regression Tests ---

type auditBaseProvider struct {
	provider.StorageProvider
	limitPut   bool
	onPutDone  func()
	deleteErr  error
	onListHook func()
	extraList  []domain.Entry
	closeCalls atomic.Int32
}

func (b *auditBaseProvider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	src := r
	if b.limitPut && size >= 0 {
		src = io.LimitReader(r, size)
	}
	ent, err := b.StorageProvider.Put(ctx, relPath, src, size, opts)
	if b.onPutDone != nil {
		b.onPutDone()
	}
	return ent, err
}

func (b *auditBaseProvider) Delete(ctx context.Context, relPath string, recursive bool) error {
	if b.deleteErr != nil {
		return b.deleteErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.StorageProvider.Delete(ctx, relPath, recursive)
}

func (b *auditBaseProvider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	entries, err := b.StorageProvider.List(ctx, dirPath, opts)
	if b.onListHook != nil {
		b.onListHook()
	}
	if err != nil {
		return nil, err
	}
	return append(entries, b.extraList...), nil
}

func (b *auditBaseProvider) Close() error {
	b.closeCalls.Add(1)
	return b.StorageProvider.Close()
}

func TestCryptPutOversizedAndTruncatedStreamCleanup(t *testing.T) {
	t.Run("OversizedStreamCleanedUpEvenWithCanceledCtx", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		mem := providertest.NewMemoryProvider("mem-oversized", domain.ProviderLocal)
		base := &auditBaseProvider{
			StorageProvider: mem,
			limitPut:        true,
			onPutDone:       cancel, // Cancel caller ctx right after base.Put returns!
		}
		p := mustWrapFast(t, base, Config{
			Passphrase:         "oversized-pass",
			FilenameEncryption: FilenameEncryptionStandard,
		})
		defer p.Close()

		// Declare 10 bytes, provide 25 bytes.
		_, err := p.Put(ctx, "oversized.bin", bytes.NewReader(bytes.Repeat([]byte("A"), 25)), 10, provider.PutOptions{Overwrite: true})
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Put(oversized) err = %v; want ErrInvalidInput", err)
		}
		remaining, listErr := mem.List(context.Background(), "", provider.ListOptions{Recursive: true})
		if listErr != nil {
			t.Fatalf("mem.List error = %v", listErr)
		}
		if len(remaining) != 0 {
			t.Fatalf("expected base object cleaned up after oversized Put, got %+v", remaining)
		}
	})

	t.Run("TruncatedStreamCleanedUpAndJoinCleanupError", func(t *testing.T) {
		ctx := context.Background()
		mem := providertest.NewMemoryProvider("mem-trunc", domain.ProviderLocal)
		cleanupBoom := errors.New("delete failed")
		base := &auditBaseProvider{
			StorageProvider: mem,
			deleteErr:       cleanupBoom,
		}
		p := mustWrapFast(t, base, Config{
			Passphrase:         "trunc-pass",
			FilenameEncryption: FilenameEncryptionStandard,
		})
		defer p.Close()

		// Declare 100 bytes, provide only 5 bytes.
		_, err := p.Put(ctx, "trunc.bin", bytes.NewReader([]byte("short")), 100, provider.PutOptions{Overwrite: true})
		if !errors.Is(err, domain.ErrInvalidInput) || !errors.Is(err, cleanupBoom) {
			t.Fatalf("Put(truncated) err = %v; want joined ErrInvalidInput + cleanupBoom", err)
		}

		// Without deleteErr, truncated file is removed cleanly.
		base.deleteErr = nil
		_, err = p.Put(ctx, "trunc2.bin", bytes.NewReader([]byte("short")), 100, provider.PutOptions{Overwrite: true})
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Put(truncated2) err = %v; want ErrInvalidInput", err)
		}
		if _, stErr := p.Stat(ctx, "trunc2.bin"); !errors.Is(stErr, domain.ErrNotFound) {
			t.Fatalf("expected trunc2.bin cleaned up, Stat err = %v", stErr)
		}
	})
}

func TestCryptListClosedProviderAndCorruptHeaderErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("ClosedProviderPropagatedDuringList", func(t *testing.T) {
		mem := providertest.NewMemoryProvider("mem-list-close", domain.ProviderLocal)
		base := &auditBaseProvider{StorageProvider: mem}
		p := mustWrapFast(t, base, Config{
			Passphrase:         "list-close-pass",
			FilenameEncryption: FilenameEncryptionStandard,
		})
		if _, err := p.Put(ctx, "doc.txt", bytes.NewReader([]byte("hello")), 5, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		// Close provider right after base.List returns raw entries so decryptFromBasePath observes p.closed.
		base.onListHook = func() { _ = p.Close() }

		if _, err := p.List(ctx, "", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("List() with closed provider err = %v; want ErrInvalidInput", err)
		}
	})

	t.Run("CorruptHeaderInStandardModeReturnsError", func(t *testing.T) {
		mem := providertest.NewMemoryProvider("mem-corrupt", domain.ProviderLocal)
		p := mustWrapFast(t, mem, Config{
			Passphrase:         "corrupt-pass",
			FilenameEncryption: FilenameEncryptionStandard,
		})
		defer p.Close()

		encName, err := p.names.EncryptSegment("corrupt.bin")
		if err != nil {
			t.Fatalf("EncryptSegment error = %v", err)
		}
		// Store a 10-byte truncated file under a validly encrypted filename.
		if _, err := mem.Put(ctx, encName, bytes.NewReader([]byte("0123456789")), 10, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("mem.Put error = %v", err)
		}
		if _, err := p.List(ctx, "", provider.ListOptions{}); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("List() with corrupt ciphertext header in standard mode err = %v; want ErrInvalidHeader", err)
		}
	})
}

func TestCryptOffModeTraversalAndDecryptSegmentSlashRejection(t *testing.T) {
	ctx := context.Background()

	t.Run("OffModeRejectsTraversalPaths", func(t *testing.T) {
		mem := providertest.NewMemoryProvider("mem-off-trav", domain.ProviderLocal)
		if err := mem.MkdirAll(ctx, "vault"); err != nil {
			t.Fatalf("mem.MkdirAll error = %v", err)
		}
		base := &auditBaseProvider{
			StorageProvider: mem,
			extraList: []domain.Entry{
				{Path: "vault/../escape.txt", Name: "escape.txt", IsDir: false, Size: EncryptedSize(5)},
			},
		}
		p := mustWrapFast(t, base, Config{
			Passphrase:         "off-trav-pass",
			FilenameEncryption: FilenameEncryptionOff,
			RootPrefix:         "vault",
		})
		defer p.Close()

		if _, err := p.decryptFromBasePath("vault/../escape.txt"); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("decryptFromBasePath traversal err = %v; want ErrPathTraversal", err)
		}
		if _, err := p.List(ctx, "", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("List() off-mode traversal err = %v; want ErrPathTraversal", err)
		}
	})

	t.Run("DecryptSegmentRejectsSlashesAndSeparatesSubkeys", func(t *testing.T) {
		mem := providertest.NewMemoryProvider("mem-slash", domain.ProviderLocal)
		p := mustWrapFast(t, mem, Config{
			Passphrase:         "slash-pass",
			FilenameEncryption: FilenameEncryptionStandard,
		})

		if len(p.names.encKey) != 32 || len(p.names.macKey) != 32 {
			t.Fatalf("expected 32-byte encKey and macKey, got %d and %d", len(p.names.encKey), len(p.names.macKey))
		}
		if bytes.Equal(p.names.encKey, p.names.macKey) {
			t.Fatal("encKey and macKey must be distinct HKDF-derived subkeys")
		}
		encKeyRef := p.names.encKey
		macKeyRef := p.names.macKey

		for _, badSeg := range []string{"a/b", `a\b`, "..", "."} {
			enc, err := p.names.EncryptSegment(badSeg)
			if err != nil {
				t.Fatalf("EncryptSegment(%q) error = %v", badSeg, err)
			}
			if _, decErr := p.names.DecryptSegment(enc); !errors.Is(decErr, ErrInvalidName) {
				t.Fatalf("DecryptSegment(enc(%q)) err = %v; want ErrInvalidName", badSeg, decErr)
			}
		}

		// Close must zeroize both encKey and macKey.
		_ = p.Close()
		for i := range encKeyRef {
			if encKeyRef[i] != 0 || macKeyRef[i] != 0 {
				t.Fatalf("name subkeys not zeroized at index %d", i)
			}
		}
	})

	t.Run("StreamZeroizeAndFactoryClosesBaseOnWrapError", func(t *testing.T) {
		mem := providertest.NewMemoryProvider("mem-factory-close", domain.ProviderLocal)
		base := &auditBaseProvider{StorageProvider: mem}
		factory := NewStandaloneFactory(func(_ context.Context, _ string) (provider.StorageProvider, error) {
			return base, nil
		})
		// Empty passphrase causes Wrap to fail; factory must close base.
		if _, err := factory(
			provider.EndpointConfig{ID: "c-fail", Config: map[string]string{"base_endpoint_id": "mem"}},
			domain.EndpointCredentials{Passphrase: ""},
			nil,
		); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("factory(empty pass) err = %v; want ErrInvalidInput", err)
		}
		if base.closeCalls.Load() != 1 {
			t.Fatalf("base.Close() calls = %d; want 1", base.closeCalls.Load())
		}

		// Verify encryptReader and decryptReader clear plaintext buffers on zeroize/Close.
		dataKey := bytes.Repeat([]byte{0x42}, 32)
		secret := []byte("sensitive-plaintext-buffer")
		er, err := newEncryptReader(bytes.NewReader(secret), dataKey, "")
		if err != nil {
			t.Fatalf("newEncryptReader error = %v", err)
		}
		ct, err := io.ReadAll(er)
		if err != nil {
			t.Fatalf("encrypt ReadAll error = %v", err)
		}
		er.zeroize()
		for i, b := range er.inBuf {
			if b != 0 {
				t.Fatalf("encryptReader.inBuf[%d] = %d; want 0 after zeroize()", i, b)
			}
		}

		dr, err := newDecryptReader(io.NopCloser(bytes.NewReader(ct)), dataKey)
		if err != nil {
			t.Fatalf("newDecryptReader error = %v", err)
		}
		pt, err := io.ReadAll(dr)
		if err != nil || !bytes.Equal(pt, secret) {
			t.Fatalf("decrypt mismatch: got %q err=%v", pt, err)
		}
		ptBacking := dr.ptBuf[:cap(dr.ptBuf)]
		_ = dr.Close()
		for i, b := range ptBacking {
			if b != 0 {
				t.Fatalf("decryptReader.ptBuf[%d] = %d; want 0 after Close()", i, b)
			}
		}
	})
}
