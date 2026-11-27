package compress

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/crypt"
	"github.com/PXSYS13/clouddock/internal/provider/local"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

func boolPtr(v bool) *bool { return &v }

type noRangeProvider struct {
	*providertest.MemoryProvider
}

func (n *noRangeProvider) Capabilities() provider.Capabilities {
	c := n.MemoryProvider.Capabilities()
	c.SupportsRangeRead = false
	return c
}

func TestCompressContractSuite_AllLevels(t *testing.T) {
	levels := []string{"", "default", "fastest", "better", "best"}
	for _, level := range levels {
		name := level
		if name == "" {
			name = "empty-default"
		}
		t.Run(name, func(t *testing.T) {
			base := providertest.NewMemoryProvider("mem-base", domain.ProviderLocal)
			p, err := Wrap("compress-"+name, base, Config{Level: level})
			if err != nil {
				t.Fatalf("Wrap(%q) error = %v", level, err)
			}
			defer p.Close()

			providertest.RunContractSuite(t, p)
		})
	}
}

func TestCompressContractSuite_WithRootPrefix(t *testing.T) {
	base := providertest.NewMemoryProvider("mem-prefix", domain.ProviderLocal)
	p, err := Wrap("compress-prefix", base, Config{
		Level:      "default",
		RootPrefix: "compressed/v1",
	})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	providertest.RunContractSuite(t, p)
}

func TestCompressHighRatioOnTextAndJSON(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-ratio", domain.ProviderLocal)
	p, err := Wrap("compress-ratio", base, Config{Level: "default"})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// Build ~256 KiB of structured JSON logs (highly compressible).
	var sb strings.Builder
	sb.WriteString(`{"records":[`)
	for i := 0; i < 2000; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"id":%d,"service":"clouddock-sync","status":"completed","message":"synchronized backup archive successfully"}`, i)
	}
	sb.WriteString(`]}`)
	payload := []byte(sb.String())
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	ent, err := p.Put(ctx, "logs/events.json", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: wantSHA,
	})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if ent.Size != int64(len(payload)) {
		t.Fatalf("entry.Size = %d; want %d", ent.Size, len(payload))
	}
	if ent.Hashes.SHA256 != wantSHA || ent.Hashes.NativeAlgo != domain.HashSHA256 || ent.Hashes.NativeHash != wantSHA {
		t.Fatalf("unexpected hashes: %+v", ent.Hashes)
	}

	// Stored size on base MUST be dramatically smaller than plaintext (> 85% reduction on repetitive JSON).
	baseStat, err := base.Stat(ctx, "logs/events.json")
	if err != nil {
		t.Fatalf("base.Stat error = %v", err)
	}
	if baseStat.Size >= int64(len(payload))/5 {
		t.Fatalf("expected high compression ratio: stored=%d plaintext=%d", baseStat.Size, len(payload))
	}

	// Verify exact CDZSTD1 header format on raw base object.
	rawRC, _, err := base.Open(ctx, "logs/events.json", 0)
	if err != nil {
		t.Fatalf("base.Open error = %v", err)
	}
	rawBytes, _ := io.ReadAll(rawRC)
	_ = rawRC.Close()
	if len(rawBytes) < HeaderSize || string(rawBytes[:8]) != Magic || rawBytes[8] != FlagZstd {
		t.Fatalf("unexpected raw header: len=%d magic=%q flag=0x%02x", len(rawBytes), rawBytes[:8], rawBytes[8])
	}
	gotOrigSize := binary.BigEndian.Uint64(rawBytes[16:24])
	if gotOrigSize != uint64(len(payload)) {
		t.Fatalf("header origSize = %d; want %d", gotOrigSize, len(payload))
	}
	if !bytes.Equal(rawBytes[24:56], sum[:]) {
		t.Fatal("header origSHA256 mismatch")
	}

	// Stat & Open round-trip (full and ranged).
	st, err := p.Stat(ctx, "logs/events.json")
	if err != nil || st.Size != int64(len(payload)) || st.Hashes.SHA256 != wantSHA {
		t.Fatalf("Stat = %+v, err=%v", st, err)
	}
	for _, off := range []int64{0, 17, 65536, int64(len(payload)) - 10, int64(len(payload)), int64(len(payload)) + 100} {
		rc, openEnt, err := p.Open(ctx, "logs/events.json", off)
		if err != nil {
			t.Fatalf("Open(offset=%d) error = %v", off, err)
		}
		got, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil {
			t.Fatalf("ReadAll(offset=%d) error = %v", off, readErr)
		}
		if openEnt.Size != int64(len(payload)) {
			t.Fatalf("openEnt.Size = %d; want %d", openEnt.Size, len(payload))
		}
		want := []byte{}
		if off < int64(len(payload)) {
			want = payload[off:]
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("offset=%d mismatch: got %d bytes want %d", off, len(got), len(want))
		}
	}
}

func TestCompressAutoSkipIncompressibleAndNoBloatFallback(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-skip", domain.ProviderLocal)
	p, err := Wrap("compress-skip", base, Config{Level: "default"}) // SkipIncompressible defaults to true
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// Even highly repetitive content with .jpg / .ZIP extension MUST be stored with FlagRaw!
	compressible := bytes.Repeat([]byte("AAAAAAAAAAAAAAAAAAAA"), 500)
	for _, name := range []string{"photos/vacation.jpg", "archives/backup.ZIP", "media/clip.mp4", "docs/manual.pdf"} {
		if _, err := p.Put(ctx, name, bytes.NewReader(compressible), int64(len(compressible)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%s) error = %v", name, err)
		}
		rawRC, _, err := base.Open(ctx, name, 0)
		if err != nil {
			t.Fatalf("base.Open(%s) error = %v", name, err)
		}
		raw, _ := io.ReadAll(rawRC)
		_ = rawRC.Close()
		if raw[8] != FlagRaw {
			t.Fatalf("%s expected FlagRaw (auto-skip), got 0x%02x", name, raw[8])
		}
		if int64(len(raw)) != int64(HeaderSize)+int64(len(compressible)) {
			t.Fatalf("%s raw size = %d; want %d", name, len(raw), HeaderSize+len(compressible))
		}

		// Verify FlagRaw range read and full read!
		for _, off := range []int64{0, 123, int64(len(compressible)) - 5} {
			rc, _, err := p.Open(ctx, name, off)
			if err != nil {
				t.Fatalf("Open(%s, %d) error = %v", name, off, err)
			}
			got, readErr := io.ReadAll(rc)
			_ = rc.Close()
			if readErr != nil || !bytes.Equal(got, compressible[off:]) {
				t.Fatalf("Open(%s, %d) readErr=%v mismatch", name, off, readErr)
			}
		}
	}

	// Random incompressible .bin data MUST automatically fall back to FlagRaw so storage never bloats!
	randomData := make([]byte, 32*1024)
	if _, err := rand.Read(randomData); err != nil {
		t.Fatalf("rand.Read error = %v", err)
	}
	if _, err := p.Put(ctx, "data/random.bin", bytes.NewReader(randomData), int64(len(randomData)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put random.bin error = %v", err)
	}
	rawRC, _, err := base.Open(ctx, "data/random.bin", 0)
	if err != nil {
		t.Fatalf("base.Open random.bin error = %v", err)
	}
	rawRand, _ := io.ReadAll(rawRC)
	_ = rawRC.Close()
	if rawRand[8] != FlagRaw {
		t.Fatalf("random.bin expected automatic fallback to FlagRaw, got 0x%02x", rawRand[8])
	}
	if int64(len(rawRand)) != int64(HeaderSize)+int64(len(randomData)) {
		t.Fatalf("random.bin stored size = %d; want %d", len(rawRand), HeaderSize+len(randomData))
	}

	// With SkipIncompressible=false, repetitive .jpg IS compressed with FlagZstd!
	pForce, err := Wrap("compress-force", base, Config{SkipIncompressible: boolPtr(false)})
	if err != nil {
		t.Fatalf("Wrap force error = %v", err)
	}
	defer pForce.Close()
	if _, err := pForce.Put(ctx, "forced.jpg", bytes.NewReader(compressible), int64(len(compressible)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put forced.jpg error = %v", err)
	}
	rawForcedRC, _, _ := base.Open(ctx, "forced.jpg", 0)
	rawForced, _ := io.ReadAll(rawForcedRC)
	_ = rawForcedRC.Close()
	if rawForced[8] != FlagZstd {
		t.Fatalf("forced.jpg with SkipIncompressible=false expected FlagZstd, got 0x%02x", rawForced[8])
	}
}

func TestCompressLargeSpoolToTempFile(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-large", domain.ProviderLocal)
	p, err := Wrap("compress-large", base, Config{Level: "fastest"})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// > 2 MiB compressible text forces rawSpool to spill to 0600 temp file.
	largeText := bytes.Repeat([]byte("CloudDock transparent Zstd streaming compression test line 0123456789\n"), 36000)
	if int64(len(largeText)) <= spoolMemLimit {
		t.Fatalf("test fixture too small: %d", len(largeText))
	}
	if _, err := p.Put(ctx, "big/log.txt", bytes.NewReader(largeText), int64(len(largeText)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put large text error = %v", err)
	}
	rc, st, err := p.Open(ctx, "big/log.txt", 0)
	if err != nil {
		t.Fatalf("Open large text error = %v", err)
	}
	got, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil || st.Size != int64(len(largeText)) || !bytes.Equal(got, largeText) {
		t.Fatalf("large text roundtrip failed: readErr=%v size=%d", readErr, st.Size)
	}

	// > 2 MiB random data forces BOTH rawSpool and compSpool to spill to 0600 temp files and fall back to FlagRaw.
	largeRand := make([]byte, spoolMemLimit+32*1024)
	if _, err := rand.Read(largeRand); err != nil {
		t.Fatalf("rand.Read error = %v", err)
	}
	if _, err := p.Put(ctx, "big/rand.bin", bytes.NewReader(largeRand), int64(len(largeRand)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put large rand error = %v", err)
	}
	rc2, st2, err := p.Open(ctx, "big/rand.bin", 0)
	if err != nil {
		t.Fatalf("Open large rand error = %v", err)
	}
	got2, readErr2 := io.ReadAll(rc2)
	_ = rc2.Close()
	if readErr2 != nil || st2.Size != int64(len(largeRand)) || !bytes.Equal(got2, largeRand) {
		t.Fatalf("large rand roundtrip failed: readErr=%v size=%d", readErr2, st2.Size)
	}
}

func TestCompressStackingWithCryptAndLocal(t *testing.T) {
	ctx := context.Background()
	payload := bytes.Repeat([]byte(`{"backup":"clouddock","nested":"compress+crypt+local","seq":42}`), 2500) // ~155 KiB (> 2 AES-GCM chunks!)

	t.Run("CompressOverCryptOverLocal", func(t *testing.T) {
		rootDir := t.TempDir()
		loc, err := local.New(provider.EndpointConfig{ID: "loc-1", Kind: domain.ProviderLocal, RootPath: rootDir}, domain.EndpointCredentials{}, nil)
		if err != nil {
			t.Fatalf("local.New error = %v", err)
		}
		enc, err := crypt.Wrap("crypt-1", loc, crypt.Config{
			Passphrase:         "stack-test-passphrase-1",
			Salt:               "stack-salt-1",
			FilenameEncryption: crypt.FilenameEncryptionStandard,
		})
		if err != nil {
			_ = loc.Close()
			t.Fatalf("crypt.Wrap error = %v", err)
		}
		comp, err := Wrap("comp-1", enc, Config{Level: "default"})
		if err != nil {
			_ = enc.Close()
			t.Fatalf("compress.Wrap error = %v", err)
		}
		defer comp.Close()

		ent, err := comp.Put(ctx, "vault/report.json", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true})
		if err != nil {
			t.Fatalf("Put error = %v", err)
		}
		if ent.Size != int64(len(payload)) {
			t.Fatalf("Put size = %d; want %d", ent.Size, len(payload))
		}

		// Local encrypted+compressed file on disk MUST be much smaller than plaintext!
		diskEntries, err := loc.List(ctx, "", provider.ListOptions{Recursive: true})
		if err != nil {
			t.Fatalf("loc.List error = %v", err)
		}
		var diskFileSize int64
		for _, de := range diskEntries {
			if !de.IsDir {
				diskFileSize = de.Size
			}
		}
		if diskFileSize == 0 || diskFileSize >= int64(len(payload))/4 {
			t.Fatalf("expected compressed+encrypted disk file << plaintext; disk=%d plain=%d", diskFileSize, len(payload))
		}

		// Stat, List, Open(0), Open(offset), Move, Delete.
		st, err := comp.Stat(ctx, "vault/report.json")
		if err != nil || st.Size != int64(len(payload)) {
			t.Fatalf("Stat = %+v, err=%v", st, err)
		}
		listed, err := comp.List(ctx, "vault", provider.ListOptions{Recursive: false})
		if err != nil || len(listed) != 1 || listed[0].Size != int64(len(payload)) {
			t.Fatalf("List = %+v, err=%v", listed, err)
		}
		for _, off := range []int64{0, 70000} {
			rc, _, err := comp.Open(ctx, "vault/report.json", off)
			if err != nil {
				t.Fatalf("Open(%d) error = %v", off, err)
			}
			got, readErr := io.ReadAll(rc)
			_ = rc.Close()
			if readErr != nil || !bytes.Equal(got, payload[off:]) {
				t.Fatalf("Open(%d) readErr=%v mismatch", off, readErr)
			}
		}
		if err := comp.Move(ctx, "vault/report.json", "vault/moved.json"); err != nil {
			t.Fatalf("Move error = %v", err)
		}
		if err := comp.Delete(ctx, "vault", true); err != nil {
			t.Fatalf("Delete error = %v", err)
		}
	})

	t.Run("CryptOverCompressOverLocal", func(t *testing.T) {
		rootDir := t.TempDir()
		loc, err := local.New(provider.EndpointConfig{ID: "loc-2", Kind: domain.ProviderLocal, RootPath: rootDir}, domain.EndpointCredentials{}, nil)
		if err != nil {
			t.Fatalf("local.New error = %v", err)
		}
		comp, err := Wrap("comp-2", loc, Config{Level: "default"})
		if err != nil {
			_ = loc.Close()
			t.Fatalf("compress.Wrap error = %v", err)
		}
		enc, err := crypt.Wrap("crypt-2", comp, crypt.Config{
			Passphrase:         "stack-test-passphrase-2",
			Salt:               "stack-salt-2",
			FilenameEncryption: crypt.FilenameEncryptionStandard,
		})
		if err != nil {
			_ = comp.Close()
			t.Fatalf("crypt.Wrap error = %v", err)
		}
		defer enc.Close()

		ent, err := enc.Put(ctx, "secret/multi-chunk.json", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true})
		if err != nil {
			t.Fatalf("Put error = %v", err)
		}
		if ent.Size != int64(len(payload)) {
			t.Fatalf("Put size = %d; want %d", ent.Size, len(payload))
		}

		st, err := enc.Stat(ctx, "secret/multi-chunk.json")
		if err != nil || st.Size != int64(len(payload)) {
			t.Fatalf("Stat = %+v, err=%v", st, err)
		}
		listed, err := enc.List(ctx, "secret", provider.ListOptions{Recursive: false})
		if err != nil || len(listed) != 1 || listed[0].Size != int64(len(payload)) {
			t.Fatalf("List = %+v, err=%v", listed, err)
		}

		// Test full read AND cross-chunk range read (offset > 64 KiB exercises crypt seeking over compress FlagRaw!).
		for _, off := range []int64{0, 1024, 65536 + 500, 131072 + 123} {
			rc, _, err := enc.Open(ctx, "secret/multi-chunk.json", off)
			if err != nil {
				t.Fatalf("Open(%d) error = %v", off, err)
			}
			got, readErr := io.ReadAll(rc)
			_ = rc.Close()
			if readErr != nil || !bytes.Equal(got, payload[off:]) {
				t.Fatalf("Open(%d) readErr=%v mismatch", off, readErr)
			}
		}

		if err := enc.Move(ctx, "secret/multi-chunk.json", "secret/renamed.json"); err != nil {
			t.Fatalf("Move error = %v", err)
		}
		if err := enc.Delete(ctx, "secret/renamed.json", false); err != nil {
			t.Fatalf("Delete error = %v", err)
		}
	})
}

func TestCompressTamperDetection(t *testing.T) {
	ctx := context.Background()
	const fileName = "tamper.txt"

	setup := func(t *testing.T, payload []byte, name string) (*providertest.MemoryProvider, *Provider, []byte) {
		t.Helper()
		base := providertest.NewMemoryProvider("mem-tamper", domain.ProviderLocal)
		p, err := Wrap("comp-tamper", base, Config{Level: "default"})
		if err != nil {
			t.Fatalf("Wrap error = %v", err)
		}
		if _, err := p.Put(ctx, name, bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		rc, _, err := base.Open(ctx, name, 0)
		if err != nil {
			t.Fatalf("base.Open error = %v", err)
		}
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()
		return base, p, raw
	}

	writeTampered := func(t *testing.T, base *providertest.MemoryProvider, name string, raw []byte) {
		t.Helper()
		_, err := base.Put(ctx, name, bytes.NewReader(raw), int64(len(raw)), provider.PutOptions{
			Overwrite: true,
			ModTime:   time.Now().UTC().Add(time.Second),
		})
		if err != nil {
			t.Fatalf("base.Put tampered error = %v", err)
		}
	}

	assertOpenFails := func(t *testing.T, p *Provider, name string, wantErr error) {
		t.Helper()
		rc, _, err := p.Open(ctx, name, 0)
		if err == nil {
			_, err = io.ReadAll(rc)
			_ = rc.Close()
		}
		if err == nil {
			t.Fatal("expected tampered file to fail on Open/Read, but succeeded!")
		}
		if wantErr != nil && !errors.Is(err, wantErr) {
			t.Fatalf("got err = %v; want errors.Is(_, %v)", err, wantErr)
		}
	}

	zstdPayload := bytes.Repeat([]byte("tamper-detection-compressible-block-0123456789\n"), 300)
	rawPayload := []byte("raw-jpg-payload-bytes-for-tamper-verification-1234567890")

	t.Run("TruncatedHeader", func(t *testing.T) {
		base, p, raw := setup(t, zstdPayload, fileName)
		defer p.Close()
		writeTampered(t, base, fileName, raw[:20])
		assertOpenFails(t, p, fileName, ErrInvalidHeader)
		if _, err := p.Stat(ctx, fileName); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("Stat(truncated header) err = %v; want ErrInvalidHeader", err)
		}
	})

	t.Run("InvalidFlags", func(t *testing.T) {
		base, p, raw := setup(t, zstdPayload, fileName)
		defer p.Close()
		raw[flagsOffset] = 0x7F
		writeTampered(t, base, fileName, raw)
		assertOpenFails(t, p, fileName, ErrInvalidHeader)
	})

	t.Run("NonZeroReservedByte", func(t *testing.T) {
		base, p, raw := setup(t, zstdPayload, fileName)
		defer p.Close()
		raw[reservedOffset+2] = 0x01
		writeTampered(t, base, fileName, raw)
		assertOpenFails(t, p, fileName, ErrInvalidHeader)
	})

	t.Run("OverflowOrigSize", func(t *testing.T) {
		base, p, raw := setup(t, zstdPayload, fileName)
		defer p.Close()
		raw[origSizeOffset] = 0xFF
		writeTampered(t, base, fileName, raw)
		assertOpenFails(t, p, fileName, ErrInvalidHeader)
	})

	t.Run("FlippedOrigSize", func(t *testing.T) {
		base, p, raw := setup(t, zstdPayload, fileName)
		defer p.Close()
		raw[origSHA256Offset-1] ^= 0x01
		writeTampered(t, base, fileName, raw)
		assertOpenFails(t, p, fileName, ErrCorruptData)
	})

	t.Run("FlippedOrigSHA256_Zstd", func(t *testing.T) {
		base, p, raw := setup(t, zstdPayload, fileName)
		defer p.Close()
		raw[origSHA256Offset+4] ^= 0x80
		writeTampered(t, base, fileName, raw)
		assertOpenFails(t, p, fileName, ErrCorruptData)
	})

	t.Run("FlippedZstdPayloadByte", func(t *testing.T) {
		base, p, raw := setup(t, zstdPayload, fileName)
		defer p.Close()
		raw[HeaderSize+len(raw[HeaderSize:])/2] ^= 0x01
		writeTampered(t, base, fileName, raw)
		assertOpenFails(t, p, fileName, ErrCorruptData)
	})

	t.Run("FlippedFlagZstdToRaw", func(t *testing.T) {
		base, p, raw := setup(t, zstdPayload, fileName)
		defer p.Close()
		raw[flagsOffset] = FlagRaw
		writeTampered(t, base, fileName, raw)
		assertOpenFails(t, p, fileName, ErrCorruptData)
	})

	t.Run("FlippedRawPayloadByte", func(t *testing.T) {
		base, p, raw := setup(t, rawPayload, "pic.jpg")
		defer p.Close()
		raw[HeaderSize+5] ^= 0x01
		writeTampered(t, base, "pic.jpg", raw)
		assertOpenFails(t, p, "pic.jpg", ErrCorruptData)
	})

	t.Run("TruncatedRawPayload", func(t *testing.T) {
		base, p, raw := setup(t, rawPayload, "pic.jpg")
		defer p.Close()
		writeTampered(t, base, "pic.jpg", raw[:len(raw)-5])
		assertOpenFails(t, p, "pic.jpg", ErrCorruptData)
	})

	t.Run("AppendedRawPayload", func(t *testing.T) {
		base, p, raw := setup(t, rawPayload, "pic.jpg")
		defer p.Close()
		writeTampered(t, base, "pic.jpg", append(raw, 0xDE, 0xAD))
		assertOpenFails(t, p, "pic.jpg", ErrCorruptData)
	})
}

func TestCompressBackwardsCompatPassthroughAndStatCache(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-compat", domain.ProviderLocal)

	// Pre-populate legacy uncompressed files directly on base (no CDZSTD1 header).
	tinyRaw := []byte("hi")
	bigRaw := []byte("legacy plain file stored before compression was enabled in clouddock")
	_, _ = base.Put(ctx, "legacy/tiny.txt", bytes.NewReader(tinyRaw), int64(len(tinyRaw)), provider.PutOptions{Overwrite: true})
	_, _ = base.Put(ctx, "legacy/big.txt", bytes.NewReader(bigRaw), int64(len(bigRaw)), provider.PutOptions{Overwrite: true})

	p, err := Wrap("comp-compat", base, Config{})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// Stat & Open passthrough (including range read).
	stTiny, err := p.Stat(ctx, "legacy/tiny.txt")
	if err != nil || stTiny.Size != int64(len(tinyRaw)) {
		t.Fatalf("Stat tiny = %+v, err=%v", stTiny, err)
	}
	rcTiny, _, err := p.Open(ctx, "legacy/tiny.txt", 0)
	if err != nil {
		t.Fatalf("Open tiny error = %v", err)
	}
	gotTiny, _ := io.ReadAll(rcTiny)
	_ = rcTiny.Close()
	if !bytes.Equal(gotTiny, tinyRaw) {
		t.Fatalf("tiny mismatch: got %q", gotTiny)
	}

	for _, off := range []int64{0, 7, 60} {
		rc, st, err := p.Open(ctx, "legacy/big.txt", off)
		if err != nil {
			t.Fatalf("Open big(%d) error = %v", off, err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if st.Size != int64(len(bigRaw)) || !bytes.Equal(got, bigRaw[off:]) {
			t.Fatalf("big(%d) mismatch: got %q", off, got)
		}
	}

	// Verify stat/list cache eliminates repeated base.Open calls!
	if _, err := p.Put(ctx, "cached/doc.txt", strings.NewReader(strings.Repeat("hello ", 100)), 600, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put cached/doc.txt error = %v", err)
	}
	// First List populates cache for legacy files; cached/doc.txt is already cached from Put.
	if _, err := p.List(ctx, "", provider.ListOptions{Recursive: true}); err != nil {
		t.Fatalf("first List error = %v", err)
	}
	opensAfterFirst := base.OpenCalls.Load()
	for i := 0; i < 5; i++ {
		if _, err := p.List(ctx, "", provider.ListOptions{Recursive: true}); err != nil {
			t.Fatalf("cached List #%d error = %v", i, err)
		}
		if _, err := p.Stat(ctx, "cached/doc.txt"); err != nil {
			t.Fatalf("cached Stat #%d error = %v", i, err)
		}
	}
	if base.OpenCalls.Load() != opensAfterFirst {
		t.Fatalf("expected zero extra base.Open calls on cached List/Stat; before=%d after=%d", opensAfterFirst, base.OpenCalls.Load())
	}

	// Non-range-capable base fallback for FlagRaw and passthrough range reads.
	noRangeBase := &noRangeProvider{MemoryProvider: providertest.NewMemoryProvider("no-range", domain.ProviderFTP)}
	_, _ = noRangeBase.Put(ctx, "raw.txt", strings.NewReader("0123456789"), 10, provider.PutOptions{Overwrite: true})
	pNoRange, err := Wrap("comp-norange", noRangeBase, Config{})
	if err != nil {
		t.Fatalf("Wrap no-range error = %v", err)
	}
	defer pNoRange.Close()
	_, _ = pNoRange.Put(ctx, "pic.jpg", strings.NewReader("abcdefghij"), 10, provider.PutOptions{Overwrite: true})

	rc1, _, err := pNoRange.Open(ctx, "raw.txt", 4)
	if err != nil {
		t.Fatalf("Open no-range passthrough error = %v", err)
	}
	got1, _ := io.ReadAll(rc1)
	_ = rc1.Close()
	if string(got1) != "456789" {
		t.Fatalf("no-range passthrough = %q; want 456789", got1)
	}

	rc2, _, err := pNoRange.Open(ctx, "pic.jpg", 3)
	if err != nil {
		t.Fatalf("Open no-range FlagRaw error = %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(got2) != "defghij" {
		t.Fatalf("no-range FlagRaw = %q; want defghij", got2)
	}
}

func TestCompressGuardsValidationAndLifecycle(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-guards", domain.ProviderLocal)

	// Wrap validation errors.
	if _, err := Wrap("c", nil, Config{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Wrap(nil base) err = %v; want ErrInvalidInput", err)
	}
	if _, err := Wrap("c", base, Config{Level: "ultra99"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Wrap(bad level) err = %v; want ErrInvalidInput", err)
	}
	if _, err := Wrap("c", base, Config{RootPrefix: "../bad"}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Wrap(bad root_prefix) err = %v; want ErrPathTraversal", err)
	}

	p, err := Wrap("comp-guards", base, Config{Level: "default"})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}

	if p.ID() != "comp-guards" || p.Kind() != domain.ProviderCompress {
		t.Fatalf("ID/Kind mismatch: %q %q", p.ID(), p.Kind())
	}
	if p.AllowedHosts() != nil {
		t.Fatalf("AllowedHosts() = %v; want nil", p.AllowedHosts())
	}
	caps := p.Capabilities()
	if !caps.SupportsRangeRead || caps.NativeHashes != nil {
		t.Fatalf("unexpected capabilities: %+v (want SupportsRangeRead=true, NativeHashes=nil)", caps)
	}

	// ExpectedSHA256 mismatch MUST fail BEFORE base.Put is invoked.
	putsBefore := base.PutCalls.Load()
	_, err = p.Put(ctx, "bad.txt", strings.NewReader("payload"), 7, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("a", 64),
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(bad sha256) err = %v; want ErrInvalidInput", err)
	}
	if base.PutCalls.Load() != putsBefore {
		t.Fatal("base.Put should not have been called on ExpectedSHA256 mismatch")
	}

	// Put overwrite=false rejection.
	if _, err := p.Put(ctx, "dir/file.txt", strings.NewReader("v1"), 2, provider.PutOptions{Overwrite: false}); err != nil {
		t.Fatalf("first Put error = %v", err)
	}
	if _, err := p.Put(ctx, "dir/file.txt", strings.NewReader("v2"), 2, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("second Put(Overwrite=false) err = %v; want ErrAlreadyExists", err)
	}

	// Open guards.
	if _, _, err := p.Open(ctx, "dir/file.txt", -5); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(negative offset) err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(root) err = %v; want ErrInvalidInput", err)
	}

	// Delete guards: root and non-empty dir with recursive=false -> ErrInvalidInput.
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(root) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "dir", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty dir, false) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "dir", true); err != nil {
		t.Fatalf("Delete(dir, true) error = %v", err)
	}

	// Move guard.
	if err := p.Move(ctx, "", "dst.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move(empty src) err = %v; want ErrInvalidInput", err)
	}

	// Close is idempotent and blocks subsequent ops.
	if err := p.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if _, err := p.Stat(ctx, "dir/file.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Stat after Close err = %v; want ErrInvalidInput", err)
	}
}

func TestCompressEdgeCasesListDepthAndCloseSemantics(t *testing.T) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-edge", domain.ProviderLocal)
	p, err := Wrap("comp-edge", base, Config{Level: "default", RootPrefix: "bucket"})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// Listing empty non-existent RootPrefix root returns empty slice, not ErrNotFound.
	empty, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: -3})
	if err != nil || len(empty) != 0 {
		t.Fatalf("List(empty rootPrefix) = %+v, err=%v; want empty nil", empty, err)
	}

	// Put validation errors.
	if _, err := p.Put(ctx, "", strings.NewReader("x"), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(root) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "x.txt", nil, 0, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(nil reader) err = %v; want ErrInvalidInput", err)
	}

	// Nested hierarchy + MaxDepth enforcement.
	data := bytes.Repeat([]byte("nested-depth-check-payload "), 200)
	if _, err := p.Put(ctx, "a/b/c.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	depth1, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil || len(depth1) != 1 || depth1[0].Path != "a" {
		t.Fatalf("List(MaxDepth=1) = %+v, err=%v", depth1, err)
	}
	unlimited, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: -1})
	if err != nil || len(unlimited) != 3 {
		t.Fatalf("List(MaxDepth=-1) = %+v, err=%v; want 3 entries", unlimited, err)
	}

	// Double Close and Read-after-Close on both verifyingReadCloser and combinedReadCloser.
	rc0, _, err := p.Open(ctx, "a/b/c.txt", 0)
	if err != nil {
		t.Fatalf("Open(0) error = %v", err)
	}
	if err := rc0.Close(); err != nil {
		t.Fatalf("rc0.Close() error = %v", err)
	}
	if err := rc0.Close(); err != nil {
		t.Fatalf("rc0 second Close() error = %v", err)
	}
	var scratch [8]byte
	if _, err := rc0.Read(scratch[:]); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("rc0.Read after Close err = %v; want ErrClosedPipe", err)
	}

	rcOff, _, err := p.Open(ctx, "a/b/c.txt", 10)
	if err != nil {
		t.Fatalf("Open(10) error = %v", err)
	}
	if err := rcOff.Close(); err != nil {
		t.Fatalf("rcOff.Close() error = %v", err)
	}
	if err := rcOff.Close(); err != nil {
		t.Fatalf("rcOff second Close() error = %v", err)
	}
	if _, err := rcOff.Read(scratch[:]); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("rcOff.Read after Close err = %v; want ErrClosedPipe", err)
	}

	// Truncated Zstd stream on Open(offset > 0) returns ErrCorruptData.
	rawRC, _, _ := base.Open(ctx, "bucket/a/b/c.txt", 0)
	raw, _ := io.ReadAll(rawRC)
	_ = rawRC.Close()
	_, _ = base.Put(ctx, "bucket/a/b/c.txt", bytes.NewReader(raw[:HeaderSize+8]), int64(HeaderSize+8), provider.PutOptions{Overwrite: true})
	if _, _, err := p.Open(ctx, "a/b/c.txt", 100); !errors.Is(err, ErrCorruptData) {
		t.Fatalf("Open(truncated zstd, offset=100) err = %v; want ErrCorruptData", err)
	}

	// Canceled context rejected promptly.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := p.Ping(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Ping(canceled) err = %v; want context.Canceled", err)
	}
	if _, err := p.Quota(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Quota(canceled) err = %v; want context.Canceled", err)
	}
}

type hookBaseProvider struct {
	*providertest.MemoryProvider
	capsOverride *provider.Capabilities
	onPut        func(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error)
	onOpen       func(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error)
	onStat       func(ctx context.Context, relPath string) (domain.Entry, error)
	onDelete     func(ctx context.Context, relPath string, recursive bool) error
	onMove       func(ctx context.Context, srcPath, dstPath string) error
}

func (h *hookBaseProvider) Capabilities() provider.Capabilities {
	if h.capsOverride != nil {
		return *h.capsOverride
	}
	return h.MemoryProvider.Capabilities()
}

func (h *hookBaseProvider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	if h.onPut != nil {
		return h.onPut(ctx, relPath, r, size, opts)
	}
	return h.MemoryProvider.Put(ctx, relPath, r, size, opts)
}

func (h *hookBaseProvider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	if h.onOpen != nil {
		return h.onOpen(ctx, relPath, offset)
	}
	return h.MemoryProvider.Open(ctx, relPath, offset)
}

func (h *hookBaseProvider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	if h.onStat != nil {
		return h.onStat(ctx, relPath)
	}
	return h.MemoryProvider.Stat(ctx, relPath)
}

func (h *hookBaseProvider) Delete(ctx context.Context, relPath string, recursive bool) error {
	if h.onDelete != nil {
		return h.onDelete(ctx, relPath, recursive)
	}
	return h.MemoryProvider.Delete(ctx, relPath, recursive)
}

func (h *hookBaseProvider) Move(ctx context.Context, srcPath, dstPath string) error {
	if h.onMove != nil {
		return h.onMove(ctx, srcPath, dstPath)
	}
	return h.MemoryProvider.Move(ctx, srcPath, dstPath)
}

func TestCompressPutContainerSHA256AndTruncatedUploadCleanup(t *testing.T) {
	ctx := context.Background()

	t.Run("PassesEncodedContainerSHA256ToBasePut", func(t *testing.T) {
		var capturedSHA string
		var capturedBytes []byte
		base := &hookBaseProvider{
			MemoryProvider: providertest.NewMemoryProvider("mem-sha", domain.ProviderLocal),
		}
		base.onPut = func(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
			data, err := io.ReadAll(r)
			if err != nil {
				return domain.Entry{}, err
			}
			capturedSHA = opts.ExpectedSHA256
			capturedBytes = data
			return base.MemoryProvider.Put(ctx, relPath, bytes.NewReader(data), int64(len(data)), opts)
		}

		p, err := Wrap("comp-sha", base, Config{Level: "fastest", TempDir: filepath.Join(t.TempDir(), "spool")})
		if err != nil {
			t.Fatalf("Wrap error = %v", err)
		}
		defer p.Close()

		// Test FlagZstd in-memory, FlagRaw in-memory, and FlagRaw spilled (> 2 MiB).
		largeRand := make([]byte, spoolMemLimit+4096)
		if _, err := rand.Read(largeRand); err != nil {
			t.Fatalf("rand.Read error = %v", err)
		}
		cases := []struct {
			name string
			data []byte
		}{
			{"text.json", bytes.Repeat([]byte(`{"k":"value"}`), 400)},
			{"photo.jpg", []byte("incompressible-image-bytes")},
			{"spilled.bin", largeRand},
		}
		for _, tc := range cases {
			capturedSHA = ""
			capturedBytes = nil
			if _, err := p.Put(ctx, tc.name, bytes.NewReader(tc.data), int64(len(tc.data)), provider.PutOptions{Overwrite: true}); err != nil {
				t.Fatalf("Put(%s) error = %v", tc.name, err)
			}
			wantSum := sha256.Sum256(capturedBytes)
			wantHex := hex.EncodeToString(wantSum[:])
			if capturedSHA != wantHex {
				t.Fatalf("Put(%s) baseOpts.ExpectedSHA256 = %q; want %q", tc.name, capturedSHA, wantHex)
			}
		}
	})

	t.Run("TruncatedBasePutReturnsErrorInvalidatesCacheAndDeletesPartial", func(t *testing.T) {
		base := &hookBaseProvider{
			MemoryProvider: providertest.NewMemoryProvider("mem-trunc", domain.ProviderLocal),
		}
		p, err := Wrap("comp-trunc", base, Config{Level: "default"})
		if err != nil {
			t.Fatalf("Wrap error = %v", err)
		}
		defer p.Close()

		// Seed valid entry to populate statCache.
		v1 := bytes.Repeat([]byte("version-one-data "), 50)
		if _, err := p.Put(ctx, "file.txt", bytes.NewReader(v1), int64(len(v1)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("initial Put error = %v", err)
		}

		// Simulate silent truncation on base.Put.
		base.onPut = func(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
			data, err := io.ReadAll(r)
			if err != nil {
				return domain.Entry{}, err
			}
			truncated := data[:len(data)-5]
			return base.MemoryProvider.Put(ctx, relPath, bytes.NewReader(truncated), int64(len(truncated)), opts)
		}

		v2 := bytes.Repeat([]byte("version-two-data "), 60)
		if _, err := p.Put(ctx, "file.txt", bytes.NewReader(v2), int64(len(v2)), provider.PutOptions{Overwrite: true}); !errors.Is(err, ErrCorruptData) {
			t.Fatalf("truncated Put err = %v; want ErrCorruptData", err)
		}
		if base.DeleteCalls.Load() == 0 {
			t.Fatal("expected best-effort Delete on truncated upload")
		}
		if _, err := base.MemoryProvider.Stat(ctx, "file.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected truncated remote object deleted, got err = %v", err)
		}

		// When cleanup Delete also fails, both errors must be joined.
		delBoom := errors.New("delete denied")
		base.onDelete = func(context.Context, string, bool) error { return delBoom }
		_, err = p.Put(ctx, "file2.txt", bytes.NewReader(v2), int64(len(v2)), provider.PutOptions{Overwrite: true})
		if !errors.Is(err, ErrCorruptData) || !errors.Is(err, delBoom) {
			t.Fatalf("truncated Put with delete failure err = %v; want joined ErrCorruptData + delBoom", err)
		}
	})
}

func TestCompressDecompressionBombAndForgedHeaderProtection(t *testing.T) {
	ctx := context.Background()

	t.Run("ForgedHugeOrigSizeRejectedImmediately", func(t *testing.T) {
		base := providertest.NewMemoryProvider("mem-bomb", domain.ProviderLocal)
		p, err := Wrap("comp-bomb", base, Config{Level: "default"})
		if err != nil {
			t.Fatalf("Wrap error = %v", err)
		}
		defer p.Close()

		// Build a valid tiny zstd payload, then forge origSize to 100 GiB in the header.
		sample := bytes.Repeat([]byte("A"), 4096)
		if _, err := p.Put(ctx, "bomb.txt", bytes.NewReader(sample), int64(len(sample)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		rc, _, _ := base.Open(ctx, "bomb.txt", 0)
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()

		const forgedSize uint64 = 100 << 30 // 100 GiB
		binary.BigEndian.PutUint64(raw[origSizeOffset:origSHA256Offset], forgedSize)
		_, _ = base.Put(ctx, "bomb.txt", bytes.NewReader(raw), int64(len(raw)), provider.PutOptions{
			Overwrite: true,
			ModTime:   time.Now().UTC().Add(time.Second),
		})

		if _, err := p.Stat(ctx, "bomb.txt"); !errors.Is(err, ErrCorruptData) {
			t.Fatalf("Stat(forged bomb) err = %v; want ErrCorruptData", err)
		}
		for _, off := range []int64{0, 1024, int64(forgedSize)} {
			if _, _, err := p.Open(ctx, "bomb.txt", off); !errors.Is(err, ErrCorruptData) {
				t.Fatalf("Open(forged bomb, offset=%d) err = %v; want ErrCorruptData", off, err)
			}
		}
	})

	t.Run("LegitimateHighRatioZerosUnderFloorAllowed", func(t *testing.T) {
		base := providertest.NewMemoryProvider("mem-zeros", domain.ProviderLocal)
		p, err := Wrap("comp-zeros", base, Config{Level: "default"})
		if err != nil {
			t.Fatalf("Wrap error = %v", err)
		}
		defer p.Close()

		// 4 MiB of zeros compresses to < 500 bytes (> 8000x ratio), must pass under 64 MiB floor.
		zeros := make([]byte, 4<<20)
		if _, err := p.Put(ctx, "zeros.bin", bytes.NewReader(zeros), int64(len(zeros)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put zeros error = %v", err)
		}
		rc, st, err := p.Open(ctx, "zeros.bin", 1<<20)
		if err != nil {
			t.Fatalf("Open zeros error = %v", err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || st.Size != int64(len(zeros)) || len(got) != 3<<20 {
			t.Fatalf("zeros read failed: err=%v st.Size=%d got=%d", err, st.Size, len(got))
		}
	})

	t.Run("ZstdWindowExceeding8MiBRejectedByDecoder", func(t *testing.T) {
		base := providertest.NewMemoryProvider("mem-win", domain.ProviderLocal)
		p, err := Wrap("comp-win", base, Config{Level: "default"})
		if err != nil {
			t.Fatalf("Wrap error = %v", err)
		}
		defer p.Close()

		// Craft a Zstd frame advertising a 16 MiB window (> decoderMaxWindow 8 MiB).
		plain := make([]byte, 9<<20)
		var compBuf bytes.Buffer
		zw, err := zstd.NewWriter(&compBuf, zstd.WithWindowSize(16<<20), zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
		if err != nil {
			t.Fatalf("zstd.NewWriter error = %v", err)
		}
		if _, err := zw.Write(plain); err != nil {
			t.Fatalf("zw.Write error = %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("zw.Close error = %v", err)
		}
		hdr := encodeHeader(containerHeader{
			flags:      FlagZstd,
			origSize:   int64(len(plain)),
			origSHA256: sha256.Sum256(plain),
		})
		container := append(hdr[:], compBuf.Bytes()...)
		_, _ = base.Put(ctx, "bigwin.zst", bytes.NewReader(container), int64(len(container)), provider.PutOptions{Overwrite: true})

		rc, _, err := p.Open(ctx, "bigwin.zst", 0)
		if err == nil {
			_, err = io.Copy(io.Discard, rc)
			_ = rc.Close()
		}
		if !errors.Is(err, ErrCorruptData) {
			t.Fatalf("16MiB window frame err = %v; want ErrCorruptData", err)
		}
	})

	t.Run("FlagRawBaseSizeMismatchRejectedOnStatAndOffsetOpen", func(t *testing.T) {
		base := providertest.NewMemoryProvider("mem-rawlen", domain.ProviderLocal)
		p, err := Wrap("comp-rawlen", base, Config{})
		if err != nil {
			t.Fatalf("Wrap error = %v", err)
		}
		defer p.Close()

		payload := []byte("0123456789abcdefghij")
		if _, err := p.Put(ctx, "img.jpg", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		rc, _, _ := base.Open(ctx, "img.jpg", 0)
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()

		// Truncate 3 bytes from stored FlagRaw object.
		_, _ = base.Put(ctx, "img.jpg", bytes.NewReader(raw[:len(raw)-3]), int64(len(raw)-3), provider.PutOptions{
			Overwrite: true,
			ModTime:   time.Now().UTC().Add(time.Second),
		})
		if _, err := p.Stat(ctx, "img.jpg"); !errors.Is(err, ErrCorruptData) {
			t.Fatalf("Stat(truncated FlagRaw) err = %v; want ErrCorruptData", err)
		}
		for _, off := range []int64{0, 5, int64(len(payload))} {
			if _, _, err := p.Open(ctx, "img.jpg", off); !errors.Is(err, ErrCorruptData) {
				t.Fatalf("Open(truncated FlagRaw, offset=%d) err = %v; want ErrCorruptData", off, err)
			}
		}
	})
}

func TestCompressOffsetIntegrityAndStickyVerifyErr(t *testing.T) {
	ctx := context.Background()

	t.Run("FlagZstdOffsetVerifiesFullSHA256AndStickyError", func(t *testing.T) {
		base := providertest.NewMemoryProvider("mem-zoff", domain.ProviderLocal)
		p, err := Wrap("comp-zoff", base, Config{Level: "default"})
		if err != nil {
			t.Fatalf("Wrap error = %v", err)
		}
		defer p.Close()

		payload := bytes.Repeat([]byte("clouddock-offset-sha-integrity-check-line\n"), 200)
		if _, err := p.Put(ctx, "doc.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		rc, _, _ := base.Open(ctx, "doc.txt", 0)
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()

		// Flip a bit in header origSHA256 so full-file SHA-256 mismatches even when reading from offset > 0.
		raw[origSHA256Offset] ^= 0xFF
		_, _ = base.Put(ctx, "doc.txt", bytes.NewReader(raw), int64(len(raw)), provider.PutOptions{
			Overwrite: true,
			ModTime:   time.Now().UTC().Add(time.Second),
		})

		for _, off := range []int64{0, 128} {
			stream, _, err := p.Open(ctx, "doc.txt", off)
			if err != nil {
				t.Fatalf("Open(offset=%d) unexpected immediate error = %v", off, err)
			}
			_, readErr := io.ReadAll(stream)
			if !errors.Is(readErr, ErrCorruptData) {
				_ = stream.Close()
				t.Fatalf("ReadAll(offset=%d) err = %v; want ErrCorruptData", off, readErr)
			}
			// Sticky error: subsequent Read MUST NOT silently return io.EOF.
			var scratch [16]byte
			n, retryErr := stream.Read(scratch[:])
			_ = stream.Close()
			if n != 0 || !errors.Is(retryErr, ErrCorruptData) {
				t.Fatalf("retry Read(offset=%d) = (%d, %v); want (0, ErrCorruptData)", off, n, retryErr)
			}
		}
	})

	t.Run("FlagRawOffsetEnforcesExactLengthPrematureAndTrailing", func(t *testing.T) {
		payload := []byte("0123456789abcdefghij") // 20 bytes
		hdr := encodeHeader(containerHeader{
			flags:      FlagRaw,
			origSize:   int64(len(payload)),
			origSHA256: sha256.Sum256(payload),
		})
		validContainer := append(hdr[:], payload...)

		for _, supportsRange := range []bool{true, false} {
			mode := "range"
			if !supportsRange {
				mode = "seq"
			}
			t.Run(mode+"_PrematureEOF", func(t *testing.T) {
				base := &hookBaseProvider{MemoryProvider: providertest.NewMemoryProvider("raw-short", domain.ProviderLocal)}
				caps := base.MemoryProvider.Capabilities()
				caps.SupportsRangeRead = supportsRange
				base.capsOverride = &caps

				base.onOpen = func(_ context.Context, _ string, off int64) (io.ReadCloser, domain.Entry, error) {
					// Report Size=0 so Open defers size check to stream read, then truncate payload by 4 bytes.
					short := validContainer[:len(validContainer)-4]
					if off > int64(len(short)) {
						off = int64(len(short))
					}
					return io.NopCloser(bytes.NewReader(short[off:])), domain.Entry{Path: "pic.jpg", Size: 0}, nil
				}
				p, _ := Wrap("c", base, Config{})
				defer p.Close()

				rc, _, err := p.Open(ctx, "pic.jpg", 5)
				if err != nil {
					t.Fatalf("Open error = %v", err)
				}
				_, readErr := io.ReadAll(rc)
				if !errors.Is(readErr, ErrCorruptData) {
					_ = rc.Close()
					t.Fatalf("ReadAll premature EOF err = %v; want ErrCorruptData", readErr)
				}
				var scratch [8]byte
				if n, retryErr := rc.Read(scratch[:]); n != 0 || !errors.Is(retryErr, ErrCorruptData) {
					_ = rc.Close()
					t.Fatalf("retry Read = (%d, %v); want (0, ErrCorruptData)", n, retryErr)
				}
				_ = rc.Close()
			})

			t.Run(mode+"_TrailingData", func(t *testing.T) {
				base := &hookBaseProvider{MemoryProvider: providertest.NewMemoryProvider("raw-trail", domain.ProviderLocal)}
				caps := base.MemoryProvider.Capabilities()
				caps.SupportsRangeRead = supportsRange
				base.capsOverride = &caps

				base.onOpen = func(_ context.Context, _ string, off int64) (io.ReadCloser, domain.Entry, error) {
					extra := append(bytes.Clone(validContainer), []byte("EXTRA")...)
					if off > int64(len(extra)) {
						off = int64(len(extra))
					}
					return io.NopCloser(bytes.NewReader(extra[off:])), domain.Entry{Path: "pic.jpg", Size: 0}, nil
				}
				p, _ := Wrap("c", base, Config{})
				defer p.Close()

				rc, _, err := p.Open(ctx, "pic.jpg", 5)
				if err != nil {
					t.Fatalf("Open error = %v", err)
				}
				got, readErr := io.ReadAll(rc)
				if !errors.Is(readErr, ErrCorruptData) {
					_ = rc.Close()
					t.Fatalf("ReadAll trailing err = %v; want ErrCorruptData", readErr)
				}
				if int64(len(got)) > int64(len(payload))-5 {
					_ = rc.Close()
					t.Fatalf("read %d bytes exceeding expected %d", len(got), len(payload)-5)
				}
				var scratch [8]byte
				if n, retryErr := rc.Read(scratch[:]); n != 0 || !errors.Is(retryErr, ErrCorruptData) {
					_ = rc.Close()
					t.Fatalf("retry Read = (%d, %v); want (0, ErrCorruptData)", n, retryErr)
				}
				_ = rc.Close()
			})
		}
	})

	t.Run("PassthroughOffsetFallbackDetectsTruncatedStream", func(t *testing.T) {
		base := &hookBaseProvider{MemoryProvider: providertest.NewMemoryProvider("raw-pass", domain.ProviderFTP)}
		caps := base.MemoryProvider.Capabilities()
		caps.SupportsRangeRead = false
		base.capsOverride = &caps
		base.onOpen = func(_ context.Context, _ string, _ int64) (io.ReadCloser, domain.Entry, error) {
			// Base claims 100 bytes, but stream ends after 10 bytes.
			return io.NopCloser(strings.NewReader("0123456789")), domain.Entry{Path: "legacy.txt", Size: 100}, nil
		}
		p, _ := Wrap("c-pass", base, Config{})
		defer p.Close()

		if _, _, err := p.Open(ctx, "legacy.txt", 50); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("Open(truncated passthrough, offset=50) err = %v; want io.ErrUnexpectedEOF", err)
		}
		// Offset past reported size returns empty EOF cleanly.
		rc, _, err := p.Open(ctx, "legacy.txt", 120)
		if err != nil {
			t.Fatalf("Open(past EOF) error = %v", err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || len(got) != 0 {
			t.Fatalf("Open(past EOF) got=%d err=%v; want 0, nil", len(got), err)
		}
	})
}

func TestCompressTempDirAndOwnerOnlySpoolPerms(t *testing.T) {
	ctx := context.Background()
	customTempDir := filepath.Join(t.TempDir(), "nested", "compress-tmp")

	sawSpoolFile := false
	base := &hookBaseProvider{MemoryProvider: providertest.NewMemoryProvider("mem-tmp", domain.ProviderLocal)}
	base.onPut = func(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
		entries, err := os.ReadDir(customTempDir)
		if err != nil {
			return domain.Entry{}, fmt.Errorf("expected custom temp dir to exist: %w", err)
		}
		for _, de := range entries {
			if strings.HasPrefix(de.Name(), "clouddock-compress-") {
				sawSpoolFile = true
			}
		}
		return base.MemoryProvider.Put(ctx, relPath, r, size, opts)
	}

	p, err := Wrap("comp-tmp", base, Config{Level: "fastest", TempDir: customTempDir})
	if err != nil {
		t.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	largeRand := make([]byte, spoolMemLimit+32*1024)
	if _, err := rand.Read(largeRand); err != nil {
		t.Fatalf("rand.Read error = %v", err)
	}
	if _, err := p.Put(ctx, "big.bin", bytes.NewReader(largeRand), int64(len(largeRand)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if !sawSpoolFile {
		t.Fatal("expected spilled spool temp file in custom TempDir during Put")
	}
	// Spool file must be removed after Put completes.
	leftovers, err := os.ReadDir(customTempDir)
	if err != nil {
		t.Fatalf("ReadDir after Put error = %v", err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected custom TempDir empty after Put, found %d files", len(leftovers))
	}
}

type failAfterReader struct {
	data []byte
	pos  int
	err  error
}

func (f *failAfterReader) Read(p []byte) (int, error) {
	if f.pos < len(f.data) {
		n := copy(p, f.data[f.pos:])
		f.pos += n
		return n, nil
	}
	return 0, f.err
}

func TestCompressStatCacheHardeningAndContextErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("ETagChangeBustsCacheAndZeroModTimeEmptyETagSkipsCache", func(t *testing.T) {
		base := &hookBaseProvider{MemoryProvider: providertest.NewMemoryProvider("mem-etag", domain.ProviderLocal)}
		p, _ := Wrap("comp-etag", base, Config{})
		defer p.Close()

		fixedTime := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		v1 := bytes.Repeat([]byte("aaaa"), 10) // 40 bytes
		v2 := bytes.Repeat([]byte("bbbb"), 10) // 40 bytes (same compressed/raw size!)
		if _, err := p.Put(ctx, "pic.jpg", bytes.NewReader(v1), int64(len(v1)), provider.PutOptions{Overwrite: true, ModTime: fixedTime}); err != nil {
			t.Fatalf("Put v1 error = %v", err)
		}
		st1, err := p.Stat(ctx, "pic.jpg")
		if err != nil {
			t.Fatalf("Stat v1 error = %v", err)
		}

		// Replace raw object directly on base with identical Size & ModTime, different ETag!
		hdr2 := encodeHeader(containerHeader{flags: FlagRaw, origSize: int64(len(v2)), origSHA256: sha256.Sum256(v2)})
		c2 := append(hdr2[:], v2...)
		if _, err := base.MemoryProvider.Put(ctx, "pic.jpg", bytes.NewReader(c2), int64(len(c2)), provider.PutOptions{Overwrite: true, ModTime: fixedTime}); err != nil {
			t.Fatalf("base Put v2 error = %v", err)
		}
		st2, err := p.Stat(ctx, "pic.jpg")
		if err != nil {
			t.Fatalf("Stat v2 error = %v", err)
		}
		if st2.Hashes.SHA256 == st1.Hashes.SHA256 {
			t.Fatalf("expected ETag change to bust statCache; both hashes = %s", st2.Hashes.SHA256)
		}

		// Zero ModTime and empty ETag must skip caching altogether.
		base.onStat = func(ctx context.Context, relPath string) (domain.Entry, error) {
			st, err := base.MemoryProvider.Stat(ctx, relPath)
			st.ModTime = time.Time{}
			st.ETag = ""
			return st, err
		}
		opensBefore := base.OpenCalls.Load()
		if _, err := p.Stat(ctx, "pic.jpg"); err != nil {
			t.Fatalf("Stat uncacheable #1 error = %v", err)
		}
		if _, err := p.Stat(ctx, "pic.jpg"); err != nil {
			t.Fatalf("Stat uncacheable #2 error = %v", err)
		}
		if base.OpenCalls.Load()-opensBefore != 2 {
			t.Fatalf("expected 2 base.Open calls when ModTime is zero and ETag is empty; got %d", base.OpenCalls.Load()-opensBefore)
		}
	})

	t.Run("CaseInsensitiveCacheKeysAndPostOpInvalidation", func(t *testing.T) {
		base := &hookBaseProvider{MemoryProvider: providertest.NewMemoryProvider("mem-ci", domain.ProviderLocal)}
		caps := base.MemoryProvider.Capabilities()
		caps.CaseSensitive = false
		base.capsOverride = &caps

		p, _ := Wrap("comp-ci", base, Config{})
		defer p.Close()

		data := bytes.Repeat([]byte("case-insensitive "), 30)
		if _, err := p.Put(ctx, "Docs/Report.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		if len(p.statCache) != 1 {
			t.Fatalf("expected 1 cache entry, got %d", len(p.statCache))
		}
		if _, ok := p.statCache["docs/report.txt"]; !ok {
			t.Fatalf("expected lowercased cache key docs/report.txt; got keys %v", p.statCache)
		}

		// Case-insensitive Stat lookup hits the same lowercased cache entry with zero extra base.Open calls.
		base.onStat = func(ctx context.Context, relPath string) (domain.Entry, error) {
			if strings.EqualFold(relPath, "Docs/Report.txt") {
				return base.MemoryProvider.Stat(ctx, "Docs/Report.txt")
			}
			return base.MemoryProvider.Stat(ctx, relPath)
		}
		opensBefore := base.OpenCalls.Load()
		stCI, err := p.Stat(ctx, "docs/report.txt")
		if err != nil || stCI.Size != int64(len(data)) {
			t.Fatalf("case-insensitive Stat = %+v, err=%v", stCI, err)
		}
		if base.OpenCalls.Load() != opensBefore {
			t.Fatalf("expected case-insensitive cache hit (0 base.Open calls); got %d", base.OpenCalls.Load()-opensBefore)
		}

		// Re-populate cache mid-Delete and mid-Move to verify post-op invalidation clears TOCTOU entries.
		base.onDelete = func(ctx context.Context, relPath string, recursive bool) error {
			p.putStatCache("Docs/Report.txt", statCacheEntry{baseSize: 1, baseModNanos: 1, isContainer: true})
			return base.MemoryProvider.Delete(ctx, "Docs/Report.txt", recursive)
		}
		if err := p.Delete(ctx, "DOCS/REPORT.TXT", false); err != nil {
			t.Fatalf("Delete error = %v", err)
		}
		if len(p.statCache) != 0 {
			t.Fatalf("expected statCache empty after post-Delete invalidation, got %d entries", len(p.statCache))
		}

		if _, err := p.Put(ctx, "Src/Item.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put Src/Item.txt error = %v", err)
		}
		base.onMove = func(ctx context.Context, srcPath, dstPath string) error {
			p.putStatCache(srcPath, statCacheEntry{baseSize: 1, baseModNanos: 1, isContainer: true})
			p.putStatCache(dstPath, statCacheEntry{baseSize: 1, baseModNanos: 1, isContainer: true})
			return base.MemoryProvider.Move(ctx, srcPath, dstPath)
		}
		if err := p.Move(ctx, "Src/Item.txt", "Dst/Item.txt"); err != nil {
			t.Fatalf("Move error = %v", err)
		}
		if len(p.statCache) != 0 {
			t.Fatalf("expected statCache empty after post-Move invalidation, got %d entries", len(p.statCache))
		}
	})

	t.Run("ContextAndTransientReadErrorsNotMisclassifiedAsCorrupt", func(t *testing.T) {
		seedBase := providertest.NewMemoryProvider("mem-seed", domain.ProviderLocal)
		seedP, _ := Wrap("seed", seedBase, Config{Level: "default"})
		payload := bytes.Repeat([]byte("stream-cancellation-test-payload-0123456789\n"), 4000)
		_, _ = seedP.Put(ctx, "stream.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true})
		rcSeed, stSeed, _ := seedBase.Open(ctx, "stream.txt", 0)
		rawContainer, _ := io.ReadAll(rcSeed)
		_ = rcSeed.Close()
		_ = seedP.Close()

		transientErr := errors.New("tcp connection reset")
		for _, tc := range []struct {
			name    string
			wantErr error
		}{
			{"Canceled", context.Canceled},
			{"DeadlineExceeded", context.DeadlineExceeded},
			{"TransientIO", transientErr},
		} {
			for _, off := range []int64{0, 50000} {
				t.Run(fmt.Sprintf("%s_offset_%d", tc.name, off), func(t *testing.T) {
					base := &hookBaseProvider{MemoryProvider: providertest.NewMemoryProvider("mem-err", domain.ProviderLocal)}
					base.onOpen = func(_ context.Context, _ string, _ int64) (io.ReadCloser, domain.Entry, error) {
						// Deliver valid header + partial compressed body, then return tc.wantErr.
						cut := HeaderSize + len(rawContainer[HeaderSize:])/2
						return io.NopCloser(&failAfterReader{
							data: rawContainer[:cut],
							err:  tc.wantErr,
						}), stSeed, nil
					}
					p, _ := Wrap("c-err", base, Config{})
					defer p.Close()

					rc, _, err := p.Open(ctx, "stream.txt", off)
					if err == nil {
						_, err = io.ReadAll(rc)
						_ = rc.Close()
					}
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("got err = %v; want errors.Is(_, %v)", err, tc.wantErr)
					}
					if errors.Is(err, ErrCorruptData) {
						t.Fatalf("err %v was misclassified as ErrCorruptData", err)
					}
				})
			}
		}
	})
}

func FuzzZstdCompressRoundTrip(f *testing.F) {
	f.Add([]byte{}, uint32(0), "empty.txt")
	f.Add([]byte("a"), uint32(0), "one.txt")
	f.Add(bytes.Repeat([]byte("hello clouddock zstd "), 200), uint32(37), "repeat.json")
	f.Add([]byte("fake jpeg bytes"), uint32(5), "photo.jpg")
	f.Add([]byte(Magic+"short"), uint32(0), "magic_prefix.bin")

	base := providertest.NewMemoryProvider("mem-fuzz", domain.ProviderLocal)
	p, err := Wrap("comp-fuzz", base, Config{Level: "fastest"})
	if err != nil {
		f.Fatalf("Wrap error = %v", err)
	}

	f.Fuzz(func(t *testing.T, payload []byte, rawOffset uint32, rawName string) {
		ctx := context.Background()
		name := "fuzz.bin"
		if validated, vErr := provider.ValidateRelPath(rawName); vErr == nil && validated != "" && !strings.ContainsRune(validated, '/') && len(validated) <= 80 {
			name = validated
		}

		sum := sha256.Sum256(payload)
		wantSHA := hex.EncodeToString(sum[:])

		ent, err := p.Put(ctx, name, bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
			Overwrite:      true,
			ExpectedSHA256: wantSHA,
		})
		if err != nil {
			t.Fatalf("Put(%q, len=%d) error = %v", name, len(payload), err)
		}
		if ent.Size != int64(len(payload)) || ent.Hashes.SHA256 != wantSHA {
			t.Fatalf("Put entry mismatch: size=%d want=%d sha=%s", ent.Size, len(payload), ent.Hashes.SHA256)
		}

		st, err := p.Stat(ctx, name)
		if err != nil {
			t.Fatalf("Stat(%q) error = %v", name, err)
		}
		if st.Size != int64(len(payload)) || st.Hashes.SHA256 != wantSHA {
			t.Fatalf("Stat mismatch: %+v", st)
		}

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
			t.Fatalf("roundtrip mismatch for %q len=%d", name, len(payload))
		}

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
			t.Fatalf("offset=%d mismatch for %q len=%d", offset, name, len(payload))
		}

		_ = p.Delete(ctx, name, false)
	})
}

func BenchmarkCompressZstd(b *testing.B) {
	ctx := context.Background()
	base := providertest.NewMemoryProvider("mem-bench", domain.ProviderLocal)
	p, err := Wrap("comp-bench", base, Config{Level: "default"})
	if err != nil {
		b.Fatalf("Wrap error = %v", err)
	}
	defer p.Close()

	// 1 MiB of realistic compressible structured text/JSON.
	line := []byte(`{"ts":"2026-11-27T10:00:00Z","node":"eu-central-1","op":"sync","path":"docs/archive/2026/report.json","ok":true,"bytes":65536}` + "\n")
	payload := bytes.Repeat(line, (1<<20)/len(line)+1)[:1<<20]

	b.SetBytes(int64(len(payload)) * 2) // 1 MiB compress Put + 1 MiB decompress Open per iteration
	b.ResetTimer()
	for b.Loop() {
		if _, err := p.Put(ctx, "bench.json", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
			b.Fatalf("Put error = %v", err)
		}
		rc, _, err := p.Open(ctx, "bench.json", 0)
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
