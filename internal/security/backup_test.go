package security

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"golang.org/x/crypto/argon2"
)

func sampleConfigBundle() ConfigBundle {
	now := time.Date(2026, 11, 27, 4, 0, 0, 0, time.UTC)
	return ConfigBundle{
		CloudDockVersion: "0.3.0",
		ExportedAt:       now,
		Endpoints: []ExportedEndpoint{
			{
				Endpoint: domain.Endpoint{
					ID:           "ep-hidrive-1",
					Name:         "Primary HiDrive",
					Kind:         domain.ProviderHiDrive,
					Config:       map[string]string{"root_prefix": "users/me"},
					AllowedHosts: []string{"api.hidrive.strato.com:443", "my.hidrive.com:443"},
					Status:       "ok",
					CreatedAt:    now,
					UpdatedAt:    now,
				},
				Credentials: &domain.EndpointCredentials{
					Password:     "TOP_SECRET_PASSWORD_999",
					AccessKey:    "AKIA_SECRET_ACCESS_KEY",
					SecretKey:    "SUPER_SECRET_S3_KEY_XYZ",
					AccessToken:  "OAUTH_ACCESS_TOKEN_SECRET",
					RefreshToken: "OAUTH_REFRESH_TOKEN_SECRET",
					PrivateKey:   "-----BEGIN PRIVATE KEY-----SECRET-----END PRIVATE KEY-----",
					Passphrase:   "CRYPT_VAULT_PASSPHRASE_SECRET",
					ClientSecret: "CLIENT_SECRET_VALUE_42",
					TokenExpiry:  1796000000,
				},
			},
			{
				Endpoint: domain.Endpoint{
					ID:        "ep-local-1",
					Name:      "Local SSD",
					Kind:      domain.ProviderLocal,
					Config:    map[string]string{"root_path": `C:\CloudDock`},
					Status:    "ok",
					CreatedAt: now,
					UpdatedAt: now,
				},
			},
		},
		PinnedFolders: []domain.PinnedFolder{
			{
				ID:          "pin-1",
				Label:       "Documents",
				LocalPath:   `C:\Users\alice\Documents`,
				DriveRoot:   `C:\`,
				IgnoreRules: []string{"*.tmp", ".git/"},
				Targets: []domain.FolderTarget{
					{
						ID:             "ft-1",
						PinnedFolderID: "pin-1",
						EndpointID:     "ep-hidrive-1",
						RemotePrefix:   "backups/docs",
						SyncMode:       domain.SyncTwoWay,
						ConflictPolicy: domain.ConflictKeepBoth,
						DeleteToTrash:  true,
						Enabled:        true,
					},
				},
				WatchFS:   true,
				Enabled:   true,
				CreatedAt: now,
				UpdatedAt: now,
			},
		},
		Jobs: []domain.SyncJob{
			{
				ID:             "job-1",
				Name:           "Nightly Backup",
				Type:           domain.JobCloudSync,
				Source:         domain.EndpointRef{EndpointID: "ep-local-1", Prefix: "archive"},
				Targets:        []domain.EndpointRef{{EndpointID: "ep-hidrive-1", Prefix: "archive"}},
				SyncMode:       domain.SyncMirrorUp,
				ConflictPolicy: domain.ConflictNewestWins,
				IgnoreRules:    []string{"Thumbs.db"},
				VerifySHA256:   true,
				ScheduleCron:   "0 2 * * *",
				Concurrency:    4,
				Enabled:        true,
				CreatedAt:      now,
				UpdatedAt:      now,
			},
		},
		NetGuardRules: []domain.NetGuardRule{
			{
				ID:          "ng-1",
				EndpointID:  "ep-hidrive-1",
				HostPattern: "api.hidrive.strato.com",
				Ports:       []int{443},
				AllowLANIP:  false,
				Enabled:     true,
				Reason:      "endpoint",
				CreatedAt:   now,
			},
		},
		Settings: map[string]string{
			"theme":            "dark",
			"default_language": "ru",
		},
	}
}

func TestConfigBundleRoundTripAndNoPlaintextLeak(t *testing.T) {
	t.Parallel()

	passphrase := "correct-horse-battery-staple!"
	in := sampleConfigBundle()

	raw, err := EncryptConfigBundle(in, passphrase)
	if err != nil {
		t.Fatalf("EncryptConfigBundle: %v", err)
	}

	// Verify envelope metadata and ensure zero plaintext secrets or config appear outside CiphertextB64.
	var env EncryptedBundle
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal EncryptedBundle: %v", err)
	}
	if env.Magic != BackupMagic {
		t.Errorf("Magic = %q, want %q", env.Magic, BackupMagic)
	}
	if env.KDF != backupKDFName {
		t.Errorf("KDF = %q, want %q", env.KDF, backupKDFName)
	}
	if env.KDFTime != backupArgonTime || env.KDFMemoryKiB != backupArgonMemKiB || env.KDFThreads != backupArgonThreads {
		t.Errorf("KDF params = (%d, %d, %d), want (%d, %d, %d)",
			env.KDFTime, env.KDFMemoryKiB, env.KDFThreads,
			backupArgonTime, backupArgonMemKiB, backupArgonThreads)
	}

	rawStr := string(raw)
	forbiddenPlaintext := []string{
		"TOP_SECRET_PASSWORD_999",
		"AKIA_SECRET_ACCESS_KEY",
		"SUPER_SECRET_S3_KEY_XYZ",
		"OAUTH_ACCESS_TOKEN_SECRET",
		"OAUTH_REFRESH_TOKEN_SECRET",
		"BEGIN PRIVATE KEY",
		"CRYPT_VAULT_PASSPHRASE_SECRET",
		"CLIENT_SECRET_VALUE_42",
		"Primary HiDrive",
		"Nightly Backup",
		"api.hidrive.strato.com",
		passphrase,
	}
	for _, secret := range forbiddenPlaintext {
		if strings.Contains(rawStr, secret) {
			t.Errorf("encrypted backup leaked plaintext %q", secret)
		}
	}

	// Two encryptions of the same bundle must produce distinct salts, nonces, and ciphertexts.
	raw2, err := EncryptConfigBundle(in, passphrase)
	if err != nil {
		t.Fatalf("second EncryptConfigBundle: %v", err)
	}
	if bytes.Equal(raw, raw2) {
		t.Fatal("two encryptions produced identical output; CSPRNG salt/nonce failed")
	}

	out, err := DecryptConfigBundle(raw, passphrase)
	if err != nil {
		t.Fatalf("DecryptConfigBundle: %v", err)
	}

	want := in
	want.FormatVersion = BackupFormatVer
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", out, want)
	}
}

func TestEncryptConfigBundleSetsDefaultsAndRejectsShortPassphrase(t *testing.T) {
	t.Parallel()

	for _, badPass := range []string{"", "1234567", "short"} {
		if _, err := EncryptConfigBundle(ConfigBundle{}, badPass); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("EncryptConfigBundle(len=%d) err = %v, want ErrInvalidInput", len(badPass), err)
		}
	}

	before := time.Now().UTC().Add(-time.Second)
	raw, err := EncryptConfigBundle(ConfigBundle{CloudDockVersion: "0.3.0"}, "12345678")
	if err != nil {
		t.Fatalf("EncryptConfigBundle min length passphrase: %v", err)
	}
	out, err := DecryptConfigBundle(raw, "12345678")
	if err != nil {
		t.Fatalf("DecryptConfigBundle: %v", err)
	}
	if out.FormatVersion != BackupFormatVer {
		t.Errorf("FormatVersion = %d, want %d", out.FormatVersion, BackupFormatVer)
	}
	if out.ExportedAt.Before(before) {
		t.Errorf("ExportedAt = %v was not defaulted to current UTC time", out.ExportedAt)
	}
}

func TestDecryptConfigBundleWrongPassphraseAndTampering(t *testing.T) {
	t.Parallel()

	const passphrase = "backup-passphrase-strong"
	raw, err := EncryptConfigBundle(sampleConfigBundle(), passphrase)
	if err != nil {
		t.Fatalf("EncryptConfigBundle: %v", err)
	}

	// Wrong passphrase fails with ErrInvalidInput (HTTP 400 in API).
	if _, err := DecryptConfigBundle(raw, "wrong-passphrase-strong"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("wrong passphrase err = %v, want ErrInvalidInput", err)
	}

	// Empty passphrase rejected with ErrInvalidInput.
	if _, err := DecryptConfigBundle(raw, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("empty passphrase err = %v, want ErrInvalidInput", err)
	}

	// Empty or oversized payload rejected with ErrInvalidInput.
	if _, err := DecryptConfigBundle(nil, passphrase); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("nil raw err = %v, want ErrInvalidInput", err)
	}
	oversized := make([]byte, maxBackupRawBytes+1)
	if _, err := DecryptConfigBundle(oversized, passphrase); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("oversized raw err = %v, want ErrInvalidInput", err)
	}

	// Invalid JSON rejected.
	if _, err := DecryptConfigBundle([]byte("{not-json"), passphrase); !errors.Is(err, domain.ErrInvalidInput) {
		t.Errorf("invalid json err = %v, want ErrInvalidInput", err)
	}

	var baseEnv EncryptedBundle
	if err := json.Unmarshal(raw, &baseEnv); err != nil {
		t.Fatalf("unmarshal baseEnv: %v", err)
	}

	flipFirstByte := func(b64 string) string {
		b, decErr := base64.StdEncoding.DecodeString(b64)
		if decErr != nil {
			t.Fatalf("decode b64: %v", decErr)
		}
		b[0] ^= 0xff
		return base64.StdEncoding.EncodeToString(b)
	}

	tamperCases := []struct {
		name      string
		mutate    func(e *EncryptedBundle)
		wantInput bool
	}{
		{
			name:      "tampered ciphertext",
			mutate:    func(e *EncryptedBundle) { e.CiphertextB64 = flipFirstByte(e.CiphertextB64) },
			wantInput: true,
		},
		{
			name:      "tampered salt",
			mutate:    func(e *EncryptedBundle) { e.SaltB64 = flipFirstByte(e.SaltB64) },
			wantInput: true,
		},
		{
			name:      "tampered nonce",
			mutate:    func(e *EncryptedBundle) { e.NonceB64 = flipFirstByte(e.NonceB64) },
			wantInput: true,
		},
		{
			name:      "tampered magic",
			mutate:    func(e *EncryptedBundle) { e.Magic = "clouddock-backup-v99" },
			wantInput: true,
		},
		{
			name:      "tampered kdf",
			mutate:    func(e *EncryptedBundle) { e.KDF = "pbkdf2" },
			wantInput: true,
		},
	}

	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			env := baseEnv
			tc.mutate(&env)
			encoded, err := json.Marshal(env)
			if err != nil {
				t.Fatalf("marshal mutated env: %v", err)
			}
			_, err = DecryptConfigBundle(encoded, passphrase)
			if err == nil {
				t.Fatalf("%s: expected decrypt failure", tc.name)
			}
			if tc.wantInput && !errors.Is(err, domain.ErrInvalidInput) {
				t.Errorf("%s: err = %v, want ErrInvalidInput", tc.name, err)
			}
		})
	}
}

func TestDecryptConfigBundleDoSBoundsRejectedFast(t *testing.T) {
	t.Parallel()

	validSalt := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	validNonce := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 12))
	validCipher := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32))

	base := EncryptedBundle{
		Magic:         BackupMagic,
		KDF:           backupKDFName,
		KDFTime:       backupArgonTime,
		KDFMemoryKiB:  backupArgonMemKiB,
		KDFThreads:    backupArgonThreads,
		SaltB64:       validSalt,
		NonceB64:      validNonce,
		CiphertextB64: validCipher,
	}

	cases := []struct {
		name   string
		mutate func(e *EncryptedBundle)
	}{
		{name: "kdf_time zero", mutate: func(e *EncryptedBundle) { e.KDFTime = 0 }},
		{name: "kdf_time exceeds tightened max 6", mutate: func(e *EncryptedBundle) { e.KDFTime = maxBackupArgonTime + 1 }},
		{name: "kdf_time absurd", mutate: func(e *EncryptedBundle) { e.KDFTime = 100000 }},
		{name: "kdf_memory too small", mutate: func(e *EncryptedBundle) { e.KDFMemoryKiB = 1024 }},
		{name: "kdf_memory exceeds tightened max 128 MiB", mutate: func(e *EncryptedBundle) { e.KDFMemoryKiB = maxBackupArgonMemKiB + 1 }},
		{name: "kdf_memory 256 MiB rejected", mutate: func(e *EncryptedBundle) { e.KDFMemoryKiB = 256 * 1024 }},
		{name: "kdf_memory absurd 4 GiB", mutate: func(e *EncryptedBundle) { e.KDFMemoryKiB = 4 * 1024 * 1024 }},
		{name: "kdf_threads zero", mutate: func(e *EncryptedBundle) { e.KDFThreads = 0 }},
		{name: "kdf_threads exceeds tightened max 8", mutate: func(e *EncryptedBundle) { e.KDFThreads = maxBackupArgonThreads + 1 }},
		{name: "kdf_threads too many", mutate: func(e *EncryptedBundle) { e.KDFThreads = 64 }},
		{name: "salt too short", mutate: func(e *EncryptedBundle) { e.SaltB64 = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 8)) }},
		{name: "salt too long", mutate: func(e *EncryptedBundle) { e.SaltB64 = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 65)) }},
		{name: "salt invalid base64", mutate: func(e *EncryptedBundle) { e.SaltB64 = "!!!not-b64!!!" }},
		{name: "nonce wrong length", mutate: func(e *EncryptedBundle) { e.NonceB64 = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 16)) }},
		{name: "nonce invalid base64", mutate: func(e *EncryptedBundle) { e.NonceB64 = "!!!not-b64!!!" }},
		{name: "ciphertext too short", mutate: func(e *EncryptedBundle) { e.CiphertextB64 = base64.StdEncoding.EncodeToString([]byte("short")) }},
		{name: "ciphertext invalid base64", mutate: func(e *EncryptedBundle) { e.CiphertextB64 = "!!!not-b64!!!" }},
	}

	if cap(backupKDFSem) != 2 {
		t.Fatalf("cap(backupKDFSem) = %d, want 2", cap(backupKDFSem))
	}
	if maxBackupArgonMemKiB != 128*1024 || maxBackupArgonTime != 6 || maxBackupArgonThreads != 8 {
		t.Fatalf("unexpected tightened KDF bounds: mem=%d time=%d threads=%d", maxBackupArgonMemKiB, maxBackupArgonTime, maxBackupArgonThreads)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := base
			tc.mutate(&env)
			raw, err := json.Marshal(env)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			start := time.Now()
			_, err = DecryptConfigBundle(raw, "some-valid-passphrase")
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Errorf("%s: err = %v, want ErrInvalidInput", tc.name, err)
			}
			if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
				t.Errorf("%s: validation took %v (should fail before running Argon2id)", tc.name, elapsed)
			}
		})
	}
}

func TestDecryptConfigBundleRejectsUnsupportedFormatVersion(t *testing.T) {
	t.Parallel()

	const passphrase = "valid-passphrase-123"
	salt := bytes.Repeat([]byte{0x44}, 32)
	nonce := bytes.Repeat([]byte{0x55}, 12)
	key := argon2.IDKey([]byte(passphrase), salt, 1, 8*1024, 1, 32)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	plaintext := []byte(`{"format_version":99,"clouddock_version":"9.9.9"}`)
	ciphertext := aead.Seal(nil, nonce, plaintext, []byte(BackupMagic))

	raw, err := json.Marshal(EncryptedBundle{
		Magic:         BackupMagic,
		KDF:           backupKDFName,
		KDFTime:       1,
		KDFMemoryKiB:  8 * 1024,
		KDFThreads:    1,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	if _, err := DecryptConfigBundle(raw, passphrase); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("unsupported format_version err = %v, want ErrInvalidInput", err)
	}

	// Validly encrypted non-JSON plaintext also maps to ErrInvalidInput.
	badJSONCipher := aead.Seal(nil, nonce, []byte("{corrupted-json"), []byte(BackupMagic))
	rawBadJSON, err := json.Marshal(EncryptedBundle{
		Magic:         BackupMagic,
		KDF:           backupKDFName,
		KDFTime:       1,
		KDFMemoryKiB:  8 * 1024,
		KDFThreads:    1,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(badJSONCipher),
	})
	if err != nil {
		t.Fatalf("marshal bad json bundle: %v", err)
	}
	if _, err := DecryptConfigBundle(rawBadJSON, passphrase); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("corrupted decrypted JSON err = %v, want ErrInvalidInput", err)
	}
}
