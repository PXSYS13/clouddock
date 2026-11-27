package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"golang.org/x/crypto/argon2"
)

const (
	BackupMagic        = "clouddock-backup-v1"
	BackupFormatVer    = 1
	minBackupPassLen   = 8
	backupArgonTime    = uint32(3)
	backupArgonMemKiB  = uint32(64 * 1024) // 64 MiB (RFC 9106)
	backupArgonThreads = uint8(4)

	backupKDFName         = "argon2id"
	backupSaltBytes       = 32
	backupNonceBytes      = 12
	backupKeyBytes        = 32
	backupMinCiphertext   = 16       // AES-GCM authentication tag size
	maxBackupRawBytes     = 32 << 20 // 32 MiB
	minBackupArgonTime    = uint32(1)
	maxBackupArgonTime    = uint32(6)
	minBackupArgonMemKiB  = uint32(8 * 1024)
	maxBackupArgonMemKiB  = uint32(128 * 1024)
	minBackupArgonThreads = uint8(1)
	maxBackupArgonThreads = uint8(8)
	minBackupSaltBytes    = 16
	maxBackupSaltBytes    = 64
)

// backupKDFSem bounds concurrent Argon2id derivations to prevent memory exhaustion
// under parallel backup export/import requests.
var backupKDFSem = make(chan struct{}, 2)

func deriveBackupKey(pass, salt []byte, timeCost, memKiB uint32, threads uint8) []byte {
	backupKDFSem <- struct{}{}
	defer func() { <-backupKDFSem }()
	return argon2.IDKey(pass, salt, timeCost, memKiB, threads, backupKeyBytes)
}

// ExportedEndpoint pairs an endpoint definition with its optional credentials
// inside a portable ConfigBundle.
type ExportedEndpoint struct {
	Endpoint    domain.Endpoint             `json:"endpoint"`
	Credentials *domain.EndpointCredentials `json:"credentials,omitempty"`
}

// ConfigBundle holds a complete portable CloudDock configuration snapshot for
// backup export and cross-machine restore.
type ConfigBundle struct {
	FormatVersion    int                   `json:"format_version"`
	CloudDockVersion string                `json:"clouddock_version"`
	ExportedAt       time.Time             `json:"exported_at"`
	Endpoints        []ExportedEndpoint    `json:"endpoints"`
	PinnedFolders    []domain.PinnedFolder `json:"pinned_folders"`
	Jobs             []domain.SyncJob      `json:"jobs"`
	NetGuardRules    []domain.NetGuardRule `json:"netguard_rules"`
	Settings         map[string]string     `json:"settings,omitempty"`
}

// EncryptedBundle is the portable JSON envelope written to .cdbackup files.
type EncryptedBundle struct {
	Magic         string `json:"magic"`
	KDF           string `json:"kdf"`
	KDFTime       uint32 `json:"kdf_time"`
	KDFMemoryKiB  uint32 `json:"kdf_memory_kib"`
	KDFThreads    uint8  `json:"kdf_threads"`
	SaltB64       string `json:"salt_b64"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
}

// EncryptConfigBundle serializes bundle and encrypts it with AES-256-GCM under
// an Argon2id key derived from passphrase, returning indented .cdbackup JSON.
func EncryptConfigBundle(bundle ConfigBundle, passphrase string) ([]byte, error) {
	if len(passphrase) < minBackupPassLen {
		return nil, fmt.Errorf("%w: backup passphrase must be at least %d characters", domain.ErrInvalidInput, minBackupPassLen)
	}

	salt := make([]byte, backupSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("backup: generate salt: %w", err)
	}
	nonce := make([]byte, backupNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("backup: generate nonce: %w", err)
	}

	bundle.FormatVersion = BackupFormatVer
	if bundle.ExportedAt.IsZero() {
		bundle.ExportedAt = time.Now().UTC()
	}

	plaintext, err := json.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("backup: marshal config bundle: %w", err)
	}
	defer clear(plaintext)

	passBytes := []byte(passphrase)
	defer clear(passBytes)

	key := deriveBackupKey(passBytes, salt, backupArgonTime, backupArgonMemKiB, backupArgonThreads)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("backup: init cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("backup: init GCM: %w", err)
	}

	ciphertext := aead.Seal(nil, nonce, plaintext, []byte(BackupMagic))

	env := EncryptedBundle{
		Magic:         BackupMagic,
		KDF:           backupKDFName,
		KDFTime:       backupArgonTime,
		KDFMemoryKiB:  backupArgonMemKiB,
		KDFThreads:    backupArgonThreads,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
	}

	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("backup: marshal encrypted envelope: %w", err)
	}
	return out, nil
}

// DecryptConfigBundle validates a .cdbackup envelope, enforces Argon2id DoS
// bounds, derives the encryption key from passphrase, and decrypts the bundle.
func DecryptConfigBundle(raw []byte, passphrase string) (ConfigBundle, error) {
	if passphrase == "" {
		return ConfigBundle{}, fmt.Errorf("%w: backup passphrase is required", domain.ErrInvalidInput)
	}
	if len(raw) == 0 {
		return ConfigBundle{}, fmt.Errorf("%w: backup payload is empty", domain.ErrInvalidInput)
	}
	if len(raw) > maxBackupRawBytes {
		return ConfigBundle{}, fmt.Errorf("%w: backup exceeds maximum size (%d bytes)", domain.ErrInvalidInput, maxBackupRawBytes)
	}

	var env EncryptedBundle
	if err := json.Unmarshal(raw, &env); err != nil {
		return ConfigBundle{}, fmt.Errorf("%w: invalid backup JSON: %v", domain.ErrInvalidInput, err)
	}

	salt, nonce, ciphertext, err := validateEncryptedBundle(env)
	if err != nil {
		return ConfigBundle{}, err
	}

	passBytes := []byte(passphrase)
	defer clear(passBytes)

	key := deriveBackupKey(passBytes, salt, env.KDFTime, env.KDFMemoryKiB, env.KDFThreads)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return ConfigBundle{}, fmt.Errorf("backup: init cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return ConfigBundle{}, fmt.Errorf("backup: init GCM: %w", err)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(BackupMagic))
	if err != nil {
		return ConfigBundle{}, fmt.Errorf("%w: backup decrypt failed (wrong passphrase or corrupted file)", domain.ErrInvalidInput)
	}
	defer clear(plaintext)

	var bundle ConfigBundle
	if err := json.Unmarshal(plaintext, &bundle); err != nil {
		return ConfigBundle{}, fmt.Errorf("%w: decode decrypted backup bundle: %v", domain.ErrInvalidInput, err)
	}
	if bundle.FormatVersion != BackupFormatVer {
		return ConfigBundle{}, fmt.Errorf("%w: unsupported backup format_version %d", domain.ErrInvalidInput, bundle.FormatVersion)
	}
	return bundle, nil
}

func validateEncryptedBundle(env EncryptedBundle) (salt, nonce, ciphertext []byte, err error) {
	if env.Magic != BackupMagic {
		return nil, nil, nil, fmt.Errorf("%w: unexpected backup magic %q", domain.ErrInvalidInput, env.Magic)
	}
	if env.KDF != backupKDFName {
		return nil, nil, nil, fmt.Errorf("%w: unsupported backup kdf %q", domain.ErrInvalidInput, env.KDF)
	}
	if env.KDFTime < minBackupArgonTime || env.KDFTime > maxBackupArgonTime {
		return nil, nil, nil, fmt.Errorf("%w: kdf_time %d out of bounds [%d..%d]", domain.ErrInvalidInput, env.KDFTime, minBackupArgonTime, maxBackupArgonTime)
	}
	if env.KDFMemoryKiB < minBackupArgonMemKiB || env.KDFMemoryKiB > maxBackupArgonMemKiB {
		return nil, nil, nil, fmt.Errorf("%w: kdf_memory_kib %d out of bounds [%d..%d]", domain.ErrInvalidInput, env.KDFMemoryKiB, minBackupArgonMemKiB, maxBackupArgonMemKiB)
	}
	if env.KDFThreads < minBackupArgonThreads || env.KDFThreads > maxBackupArgonThreads {
		return nil, nil, nil, fmt.Errorf("%w: kdf_threads %d out of bounds [%d..%d]", domain.ErrInvalidInput, env.KDFThreads, minBackupArgonThreads, maxBackupArgonThreads)
	}

	salt, err = base64.StdEncoding.DecodeString(env.SaltB64)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: invalid salt_b64: %v", domain.ErrInvalidInput, err)
	}
	if len(salt) < minBackupSaltBytes || len(salt) > maxBackupSaltBytes {
		return nil, nil, nil, fmt.Errorf("%w: salt length %d out of bounds [%d..%d]", domain.ErrInvalidInput, len(salt), minBackupSaltBytes, maxBackupSaltBytes)
	}

	nonce, err = base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: invalid nonce_b64: %v", domain.ErrInvalidInput, err)
	}
	if len(nonce) != backupNonceBytes {
		return nil, nil, nil, fmt.Errorf("%w: nonce length %d, want %d", domain.ErrInvalidInput, len(nonce), backupNonceBytes)
	}

	ciphertext, err = base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: invalid ciphertext_b64: %v", domain.ErrInvalidInput, err)
	}
	if len(ciphertext) < backupMinCiphertext {
		return nil, nil, nil, fmt.Errorf("%w: ciphertext too short (%d bytes)", domain.ErrInvalidInput, len(ciphertext))
	}

	return salt, nonce, ciphertext, nil
}
