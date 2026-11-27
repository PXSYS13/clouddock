package security

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/PXSYS13/clouddock/internal/domain"
)

func testMasterKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	return key
}

func TestNewVaultValidation(t *testing.T) {
	tests := []struct {
		name    string
		keyLen  int
		wantErr bool
	}{
		{name: "empty key", keyLen: 0, wantErr: true},
		{name: "16 bytes too short", keyLen: 16, wantErr: true},
		{name: "31 bytes too short", keyLen: 31, wantErr: true},
		{name: "33 bytes too long", keyLen: 33, wantErr: true},
		{name: "32 bytes valid", keyLen: 32, wantErr: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := make([]byte, tt.keyLen)
			v, err := NewVault(key)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error for key length %d, got nil", tt.keyLen)
				}
				if !errors.Is(err, domain.ErrInvalidInput) {
					t.Errorf("expected ErrInvalidInput, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !v.IsUnlocked() {
				t.Error("expected newly created vault to be unlocked")
			}
			if v.KeyPath() != "" {
				t.Errorf("expected empty KeyPath for NewVault, got %q", v.KeyPath())
			}
		})
	}
}

func TestVaultOpenOrCreateRoundtrip(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "sub", "vault.key")

	v1, err := OpenOrCreateVault(keyPath)
	if err != nil {
		t.Fatalf("OpenOrCreateVault create: %v", err)
	}
	if v1.KeyPath() != keyPath {
		t.Errorf("KeyPath() = %q, want %q", v1.KeyPath(), keyPath)
	}
	if !v1.IsUnlocked() {
		t.Fatal("expected vault unlocked after create")
	}

	blob, err := v1.EncryptField("ep-1", "password", []byte("s3cr3t-value"))
	if err != nil {
		t.Fatalf("EncryptField: %v", err)
	}

	// Re-open existing key file in a fresh Vault instance.
	v2, err := OpenOrCreateVault(keyPath)
	if err != nil {
		t.Fatalf("OpenOrCreateVault reopen: %v", err)
	}
	got, err := v2.DecryptField("ep-1", "password", blob)
	if err != nil {
		t.Fatalf("DecryptField after reopen: %v", err)
	}
	if string(got) != "s3cr3t-value" {
		t.Errorf("decrypted = %q, want %q", string(got), "s3cr3t-value")
	}

	// Reject empty keyPath.
	if _, err := OpenOrCreateVault(""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("expected ErrInvalidInput for empty keyPath, got %v", err)
	}

	// Reject corrupt key file of wrong length.
	badKeyPath := filepath.Join(tmpDir, "bad.key")
	if err := os.WriteFile(badKeyPath, []byte("short"), 0o600); err != nil {
		t.Fatalf("write bad key: %v", err)
	}
	if _, err := OpenOrCreateVault(badKeyPath); err == nil {
		t.Error("expected error when opening corrupt key file")
	}
}

func TestVaultEncryptDecryptSecurityProperties(t *testing.T) {
	v, err := NewVault(testMasterKey(t))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}

	t.Run("wire format version and random nonce", func(t *testing.T) {
		pt := []byte("identical-plaintext")
		c1, err := v.EncryptField("ep-a", "token", pt)
		if err != nil {
			t.Fatalf("EncryptField c1: %v", err)
		}
		c2, err := v.EncryptField("ep-a", "token", pt)
		if err != nil {
			t.Fatalf("EncryptField c2: %v", err)
		}
		if len(c1) == 0 || c1[0] != 0x01 {
			t.Fatalf("expected wire version byte 0x01, got %v", c1)
		}
		if bytes.Equal(c1, c2) {
			t.Fatal("encrypting identical plaintext produced identical ciphertext (nonce not random)")
		}
		p1, err := v.DecryptField("ep-a", "token", c1)
		if err != nil || !bytes.Equal(p1, pt) {
			t.Fatalf("decrypt c1 failed: err=%v got=%q", err, p1)
		}
		p2, err := v.DecryptField("ep-a", "token", c2)
		if err != nil || !bytes.Equal(p2, pt) {
			t.Fatalf("decrypt c2 failed: err=%v got=%q", err, p2)
		}
	})

	t.Run("empty plaintext roundtrip", func(t *testing.T) {
		blob, err := v.EncryptField("ep-empty", "note", nil)
		if err != nil {
			t.Fatalf("EncryptField empty: %v", err)
		}
		got, err := v.DecryptField("ep-empty", "note", blob)
		if err != nil {
			t.Fatalf("DecryptField empty: %v", err)
		}
		if len(got) != 0 {
			t.Errorf("expected empty plaintext, got %q", got)
		}
	})

	t.Run("tampered ciphertext rejected", func(t *testing.T) {
		blob, err := v.EncryptField("ep-tamper", "secret", []byte("sensitive-data"))
		if err != nil {
			t.Fatalf("EncryptField: %v", err)
		}

		// Flip version byte.
		badVer := append([]byte(nil), blob...)
		badVer[0] = 0x02
		if _, err := v.DecryptField("ep-tamper", "secret", badVer); err == nil {
			t.Error("expected error for unsupported version byte")
		}

		// Flip last byte (GCM auth tag).
		badTag := append([]byte(nil), blob...)
		badTag[len(badTag)-1] ^= 0xFF
		if _, err := v.DecryptField("ep-tamper", "secret", badTag); err == nil {
			t.Error("expected error for tampered auth tag")
		}

		// Flip middle byte (nonce/ciphertext).
		badMid := append([]byte(nil), blob...)
		badMid[len(badMid)/2] ^= 0x01
		if _, err := v.DecryptField("ep-tamper", "secret", badMid); err == nil {
			t.Error("expected error for tampered ciphertext/nonce")
		}

		// Truncated blob.
		if _, err := v.DecryptField("ep-tamper", "secret", blob[:10]); err == nil {
			t.Error("expected error for truncated blob")
		}
	})

	t.Run("AAD cross-endpoint and cross-field rejection", func(t *testing.T) {
		blob, err := v.EncryptField("endpoint-1", "password", []byte("pw123"))
		if err != nil {
			t.Fatalf("EncryptField: %v", err)
		}
		if _, err := v.DecryptField("endpoint-2", "password", blob); err == nil {
			t.Error("expected AAD mismatch across endpoints")
		}
		if _, err := v.DecryptField("endpoint-1", "access_token", blob); err == nil {
			t.Error("expected AAD mismatch across fields")
		}
	})

	t.Run("AAD delimiter rejected", func(t *testing.T) {
		if _, err := v.EncryptField("ep|1", "password", []byte("x")); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("expected ErrInvalidInput for '|' in endpointID, got %v", err)
		}
		if _, err := v.DecryptField("ep1", "pass|word", []byte("x")); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("expected ErrInvalidInput for '|' in field, got %v", err)
		}
		if _, err := v.EncryptOAuth("ep|1", "token", []byte("x")); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("expected ErrInvalidInput for '|' in oauth endpointID, got %v", err)
		}
		if _, err := v.DecryptOAuth("ep1", "to|ken", []byte("x")); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("expected ErrInvalidInput for '|' in oauth field, got %v", err)
		}
	})

	t.Run("subkey domain separation between cred and oauth", func(t *testing.T) {
		credBlob, err := v.EncryptField("ep-1", "token", []byte("abc"))
		if err != nil {
			t.Fatalf("EncryptField: %v", err)
		}
		oauthBlob, err := v.EncryptOAuth("ep-1", "token", []byte("abc"))
		if err != nil {
			t.Fatalf("EncryptOAuth: %v", err)
		}
		got, err := v.DecryptOAuth("ep-1", "token", oauthBlob)
		if err != nil || string(got) != "abc" {
			t.Fatalf("DecryptOAuth failed: err=%v got=%q", err, got)
		}
		if _, err := v.DecryptOAuth("ep-1", "token", credBlob); err == nil {
			t.Error("expected oauth subkey to reject cred subkey ciphertext")
		}
		if _, err := v.DecryptField("ep-1", "token", oauthBlob); err == nil {
			t.Error("expected cred subkey to reject oauth subkey ciphertext")
		}
	})
}

func TestVaultCredentialsRoundtrip(t *testing.T) {
	v, err := NewVault(testMasterKey(t))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}

	want := domain.EndpointCredentials{
		Password:     "p@ssw0rd!",
		AccessKey:    "AKIAEXAMPLE",
		SecretKey:    "secret-key-xyz",
		AccessToken:  "ya29.access",
		RefreshToken: "1//refresh",
		PrivateKey:   "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----",
		Passphrase:   "pass",
		ClientSecret: "cs-123",
		TokenExpiry:  1790000000,
	}

	blob, err := v.EncryptCredentials("ep-s3", want)
	if err != nil {
		t.Fatalf("EncryptCredentials: %v", err)
	}

	got, err := v.DecryptCredentials("ep-s3", blob)
	if err != nil {
		t.Fatalf("DecryptCredentials: %v", err)
	}
	if got != want {
		t.Errorf("credentials mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}

	if _, err := v.DecryptCredentials("ep-other", blob); err == nil {
		t.Error("expected cross-endpoint DecryptCredentials to fail")
	}

	// Corrupt JSON encrypted under credentials field must fail unmarshaling.
	badJSONBlob, err := v.EncryptField("ep-s3", "credentials", []byte("{not-json"))
	if err != nil {
		t.Fatalf("EncryptField bad json: %v", err)
	}
	if _, err := v.DecryptCredentials("ep-s3", badJSONBlob); err == nil {
		t.Error("expected DecryptCredentials to fail on corrupt JSON")
	}
}

func TestVaultLockAndPlanSigning(t *testing.T) {
	v, err := NewVault(testMasterKey(t))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}

	payload := []byte(`{"plan_id":"plan-42","deletes":3}`)
	sig := v.SignPlan(payload)
	if sig == "" {
		t.Fatal("expected non-empty signature")
	}
	if !v.VerifyPlan(payload, sig) {
		t.Fatal("expected valid signature to verify")
	}
	if v.VerifyPlan([]byte(`{"plan_id":"plan-42","deletes":4}`), sig) {
		t.Error("expected tampered payload to fail verification")
	}
	if v.VerifyPlan(payload, "not-valid-hex") {
		t.Error("expected invalid hex signature to fail verification")
	}
	if v.VerifyPlan(payload, "") {
		t.Error("expected empty signature to fail verification")
	}

	// Different vault must reject signature.
	other, err := NewVault(testMasterKey(t))
	if err != nil {
		t.Fatalf("NewVault other: %v", err)
	}
	if other.VerifyPlan(payload, sig) {
		t.Error("expected different vault key to reject signature")
	}

	blob, err := v.EncryptField("ep-1", "f", []byte("hi"))
	if err != nil {
		t.Fatalf("EncryptField before lock: %v", err)
	}

	// Lock vault and verify ErrVaultLocked everywhere.
	v.Lock()
	if v.IsUnlocked() {
		t.Fatal("expected IsUnlocked() == false after Lock()")
	}
	if _, err := v.EncryptField("ep-1", "f", []byte("hi")); !errors.Is(err, domain.ErrVaultLocked) {
		t.Errorf("EncryptField after Lock: got %v, want ErrVaultLocked", err)
	}
	if _, err := v.DecryptField("ep-1", "f", blob); !errors.Is(err, domain.ErrVaultLocked) {
		t.Errorf("DecryptField after Lock: got %v, want ErrVaultLocked", err)
	}
	if _, err := v.EncryptCredentials("ep-1", domain.EndpointCredentials{Password: "x"}); !errors.Is(err, domain.ErrVaultLocked) {
		t.Errorf("EncryptCredentials after Lock: got %v, want ErrVaultLocked", err)
	}
	if _, err := v.DecryptCredentials("ep-1", blob); !errors.Is(err, domain.ErrVaultLocked) {
		t.Errorf("DecryptCredentials after Lock: got %v, want ErrVaultLocked", err)
	}
	if _, err := v.EncryptOAuth("ep-1", "f", []byte("hi")); !errors.Is(err, domain.ErrVaultLocked) {
		t.Errorf("EncryptOAuth after Lock: got %v, want ErrVaultLocked", err)
	}
	if _, err := v.DecryptOAuth("ep-1", "f", blob); !errors.Is(err, domain.ErrVaultLocked) {
		t.Errorf("DecryptOAuth after Lock: got %v, want ErrVaultLocked", err)
	}
	if gotSig := v.SignPlan(payload); gotSig != "" {
		t.Errorf("SignPlan after Lock: got %q, want empty", gotSig)
	}
	if v.VerifyPlan(payload, sig) {
		t.Error("VerifyPlan after Lock: expected false")
	}
}

func TestGenerateRandomToken(t *testing.T) {
	if _, err := GenerateRandomToken(0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("expected ErrInvalidInput for 0 bytes, got %v", err)
	}
	if _, err := GenerateRandomToken(-5); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("expected ErrInvalidInput for negative bytes, got %v", err)
	}

	t1, err := GenerateRandomToken(32)
	if err != nil {
		t.Fatalf("GenerateRandomToken(32): %v", err)
	}
	t2, err := GenerateRandomToken(32)
	if err != nil {
		t.Fatalf("GenerateRandomToken(32) second: %v", err)
	}
	if len(t1) != 64 {
		t.Errorf("expected 64 hex chars, got %d", len(t1))
	}
	if _, err := hex.DecodeString(t1); err != nil {
		t.Errorf("token is not valid hex: %v", err)
	}
	if t1 == t2 {
		t.Error("expected distinct random tokens")
	}
}

func TestSecretStringNeverLeaks(t *testing.T) {
	const raw = "ULTRA_SECRET_TOKEN_987654321"
	s := NewSecret(raw)

	if s.Expose() != raw {
		t.Fatalf("Expose() = %q, want %q", s.Expose(), raw)
	}
	if s.IsEmpty() {
		t.Error("expected non-empty secret")
	}
	if !NewSecret("").IsEmpty() {
		t.Error("expected empty secret to report IsEmpty() == true")
	}

	checks := map[string]string{
		"String()":   s.String(),
		"GoString()": s.GoString(),
		"%s":         fmt.Sprintf("val=%s", s),
		"%v":         fmt.Sprintf("%v", s),
		"%+v":        fmt.Sprintf("%+v", s),
		"%#v":        fmt.Sprintf("%#v", s),
		"ptr %v":     fmt.Sprintf("%v", &s),
		"struct %+v": fmt.Sprintf("%+v", struct{ Token SecretString }{Token: s}),
	}
	for name, out := range checks {
		if strings.Contains(out, raw) {
			t.Errorf("%s leaked secret: %q", name, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Errorf("%s did not contain [REDACTED]: %q", name, out)
		}
	}

	// JSON marshaling.
	jBytes, err := json.Marshal(struct {
		Token SecretString `json:"token"`
	}{Token: s})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(jBytes), raw) {
		t.Errorf("json.Marshal leaked secret: %s", jBytes)
	}
	if string(jBytes) != `{"token":"[REDACTED]"}` {
		t.Errorf("json.Marshal = %s, want %s", jBytes, `{"token":"[REDACTED]"}`)
	}

	// Text marshaling.
	tBytes, err := s.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	if string(tBytes) != "[REDACTED]" {
		t.Errorf("MarshalText = %q, want [REDACTED]", tBytes)
	}

	// slog.LogValuer.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("auth check", "secret", s, "secret_ptr", &s)
	logOut := logBuf.String()
	if strings.Contains(logOut, raw) {
		t.Errorf("slog leaked secret: %s", logOut)
	}
	if !strings.Contains(logOut, "[REDACTED]") {
		t.Errorf("slog did not contain [REDACTED]: %s", logOut)
	}
}

func TestWriteOwnerOnlyFile(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "nested", "owner.key")
	payload := []byte("top-secret-key-bytes")

	if err := WriteOwnerOnlyFile(target, payload); err != nil {
		t.Fatalf("WriteOwnerOnlyFile: %v", err)
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("file content = %q, want %q", got, payload)
	}

	// Overwrite existing file must succeed as well.
	payload2 := []byte("rotated-secret-key-bytes")
	if err := WriteOwnerOnlyFile(target, payload2); err != nil {
		t.Fatalf("WriteOwnerOnlyFile overwrite: %v", err)
	}
	got2, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile after overwrite: %v", err)
	}
	if !bytes.Equal(got2, payload2) {
		t.Errorf("overwritten content = %q, want %q", got2, payload2)
	}

	if err := EnforceOwnerOnlyPerms(target); err != nil {
		t.Fatalf("EnforceOwnerOnlyPerms: %v", err)
	}
	if err := WriteOwnerOnlyFile("", payload); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("expected ErrInvalidInput for empty path in WriteOwnerOnlyFile, got %v", err)
	}
	if err := EnforceOwnerOnlyPerms(""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("expected ErrInvalidInput for empty path in EnforceOwnerOnlyPerms, got %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("file mode = %04o, want 0600", perm)
		}
	}
}

func TestNewPinnedTLSConfig(t *testing.T) {
	t.Run("default TLS 1.2 without pin", func(t *testing.T) {
		cfg, err := NewPinnedTLSConfig("example.com", "")
		if err != nil {
			t.Fatalf("NewPinnedTLSConfig: %v", err)
		}
		if cfg.MinVersion < tls.VersionTLS12 {
			t.Errorf("MinVersion = %x, want >= TLS 1.2", cfg.MinVersion)
		}
		if cfg.ServerName != "example.com" {
			t.Errorf("ServerName = %q, want example.com", cfg.ServerName)
		}
		if cfg.InsecureSkipVerify {
			t.Error("InsecureSkipVerify must be false")
		}
	})

	t.Run("invalid pin rejected", func(t *testing.T) {
		if _, err := NewPinnedTLSConfig("example.com", "not-hex"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("expected ErrInvalidInput for invalid hex, got %v", err)
		}
		if _, err := NewPinnedTLSConfig("example.com", "deadbeef"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("expected ErrInvalidInput for short hash, got %v", err)
		}
	})

	t.Run("live TLS handshake with matching and mismatching pins", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		leaf := srv.Certificate()
		sum := sha256.Sum256(leaf.Raw)
		fpHex := hex.EncodeToString(sum[:])

		// Format with sha256: prefix and colons to verify normalization.
		var colonParts []string
		for _, b := range sum {
			colonParts = append(colonParts, fmt.Sprintf("%02X", b))
		}
		fpColon := "SHA256:" + strings.Join(colonParts, ":")

		pool := x509.NewCertPool()
		pool.AddCert(leaf)

		for _, fp := range []string{fpHex, fpColon} {
			tlsCfg, err := NewPinnedTLSConfig("", fp)
			if err != nil {
				t.Fatalf("NewPinnedTLSConfig(%q): %v", fp, err)
			}
			tlsCfg.RootCAs = pool
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
			resp, err := client.Get(srv.URL)
			if err != nil {
				t.Fatalf("GET with valid pin %q failed: %v", fp, err)
			}
			_ = resp.Body.Close()
		}

		// Wrong fingerprint must fail handshake.
		wrongSum := sum
		wrongSum[0] ^= 0xFF
		badCfg, err := NewPinnedTLSConfig("", hex.EncodeToString(wrongSum[:]))
		if err != nil {
			t.Fatalf("NewPinnedTLSConfig wrong pin: %v", err)
		}
		badCfg.RootCAs = pool
		badClient := &http.Client{Transport: &http.Transport{TLSClientConfig: badCfg}}
		resp, err := badClient.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected TLS handshake to fail on mismatched fingerprint")
		}

		// Direct check when peer presents no certificates.
		if err := badCfg.VerifyConnection(tls.ConnectionState{}); err == nil {
			t.Error("expected error when PeerCertificates is empty")
		}
	})
}
