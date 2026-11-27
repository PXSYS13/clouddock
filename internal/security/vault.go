package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/PXSYS13/clouddock/internal/domain"
)

const (
	vaultKeySize     = 32
	vaultWireVersion = byte(0x01)

	hkdfInfoCred  = "clouddock-v1-cred"
	hkdfInfoPlan  = "clouddock-v1-plan"
	hkdfInfoOAuth = "clouddock-v1-oauth"
)

// Vault provides AES-256-GCM envelope encryption with domain-separated HKDF subkeys
// and HMAC-SHA256 signing for dry-run execution plans.
type Vault struct {
	mu        sync.RWMutex
	keyPath   string
	unlocked  bool
	credKey   []byte
	planKey   []byte
	oauthKey  []byte
	credAEAD  cipher.AEAD
	oauthAEAD cipher.AEAD
}

// OpenOrCreateVault loads an existing 32-byte master DEK from keyPath or generates
// and persists a new owner-only key file if it does not yet exist.
func OpenOrCreateVault(keyPath string) (*Vault, error) {
	if strings.TrimSpace(keyPath) == "" {
		return nil, fmt.Errorf("%w: vault key path must not be empty", domain.ErrInvalidInput)
	}

	// #nosec G304 -- keyPath is the application-configured vault.key path
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read vault key %s: %w", keyPath, err)
		}

		dek := make([]byte, vaultKeySize)
		defer clear(dek)
		if _, err := rand.Read(dek); err != nil {
			return nil, fmt.Errorf("generate vault master key: %w", err)
		}
		if err := WriteOwnerOnlyFile(keyPath, dek); err != nil {
			return nil, fmt.Errorf("write vault key %s: %w", keyPath, err)
		}

		v, err := NewVault(dek)
		if err != nil {
			return nil, err
		}
		v.keyPath = keyPath
		return v, nil
	}
	defer clear(raw)

	if err := EnforceOwnerOnlyPerms(keyPath); err != nil {
		return nil, fmt.Errorf("enforce vault key permissions on %s: %w", keyPath, err)
	}

	v, err := NewVault(raw)
	if err != nil {
		return nil, fmt.Errorf("load vault key %s: %w", keyPath, err)
	}
	v.keyPath = keyPath
	return v, nil
}

// NewVault constructs an unlocked Vault from a 32-byte master DEK by deriving three
// independent 32-byte HKDF-SHA256 subkeys (credKey, planKey, oauthKey).
func NewVault(masterDEK []byte) (*Vault, error) {
	if len(masterDEK) != vaultKeySize {
		return nil, fmt.Errorf("%w: master key must be %d bytes, got %d", domain.ErrInvalidInput, vaultKeySize, len(masterDEK))
	}

	credKey, err := hkdf.Key(sha256.New, masterDEK, nil, hkdfInfoCred, vaultKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive credential subkey: %w", err)
	}
	planKey, err := hkdf.Key(sha256.New, masterDEK, nil, hkdfInfoPlan, vaultKeySize)
	if err != nil {
		clear(credKey)
		return nil, fmt.Errorf("derive plan subkey: %w", err)
	}
	oauthKey, err := hkdf.Key(sha256.New, masterDEK, nil, hkdfInfoOAuth, vaultKeySize)
	if err != nil {
		clear(credKey)
		clear(planKey)
		return nil, fmt.Errorf("derive oauth subkey: %w", err)
	}

	credAEAD, err := newGCMRandomNonce(credKey)
	if err != nil {
		clear(credKey)
		clear(planKey)
		clear(oauthKey)
		return nil, fmt.Errorf("init credential cipher: %w", err)
	}
	oauthAEAD, err := newGCMRandomNonce(oauthKey)
	if err != nil {
		clear(credKey)
		clear(planKey)
		clear(oauthKey)
		return nil, fmt.Errorf("init oauth cipher: %w", err)
	}

	return &Vault{
		unlocked:  true,
		credKey:   credKey,
		planKey:   planKey,
		oauthKey:  oauthKey,
		credAEAD:  credAEAD,
		oauthAEAD: oauthAEAD,
	}, nil
}

func newGCMRandomNonce(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func fieldAAD(endpointID, field string) ([]byte, error) {
	if strings.Contains(endpointID, "|") || strings.Contains(field, "|") {
		return nil, fmt.Errorf("%w: AAD components must not contain '|'", domain.ErrInvalidInput)
	}
	return []byte("v1|" + endpointID + "|" + field), nil
}

func oauthAAD(endpointID, field string) ([]byte, error) {
	if strings.Contains(endpointID, "|") || strings.Contains(field, "|") {
		return nil, fmt.Errorf("%w: AAD components must not contain '|'", domain.ErrInvalidInput)
	}
	return []byte("v1|oauth|" + endpointID + "|" + field), nil
}

func sealEnvelope(aead cipher.AEAD, aad, plaintext []byte) []byte {
	dst := make([]byte, 1, 1+len(plaintext)+aead.Overhead())
	dst[0] = vaultWireVersion
	// #nosec G407 -- cipher.NewGCMWithRandomNonce generates a fresh CSPRNG nonce when nonce is nil
	return aead.Seal(dst, nil, plaintext, aad)
}

func openEnvelope(aead cipher.AEAD, aad, blob []byte) ([]byte, error) {
	if len(blob) < 1+aead.Overhead() {
		return nil, fmt.Errorf("decrypt field: ciphertext too short")
	}
	if blob[0] != vaultWireVersion {
		return nil, fmt.Errorf("decrypt field: unsupported wire version 0x%02x", blob[0])
	}
	pt, err := aead.Open(nil, nil, blob[1:], aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt field: authentication failed: %w", err)
	}
	return pt, nil
}

// EncryptField encrypts plaintext bound to endpointID and field via AAD "v1|<endpointID>|<field>".
// Wire format: [0x01][nonce || ciphertext || tag].
func (v *Vault) EncryptField(endpointID, field string, plaintext []byte) ([]byte, error) {
	aad, err := fieldAAD(endpointID, field)
	if err != nil {
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.unlocked || v.credAEAD == nil {
		return nil, domain.ErrVaultLocked
	}
	return sealEnvelope(v.credAEAD, aad, plaintext), nil
}

// DecryptField decrypts a blob created by EncryptField and verifies AAD "v1|<endpointID>|<field>".
func (v *Vault) DecryptField(endpointID, field string, blob []byte) ([]byte, error) {
	aad, err := fieldAAD(endpointID, field)
	if err != nil {
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.unlocked || v.credAEAD == nil {
		return nil, domain.ErrVaultLocked
	}
	return openEnvelope(v.credAEAD, aad, blob)
}

// EncryptOAuth encrypts OAuth state/token material using the isolated oauthKey subkey.
func (v *Vault) EncryptOAuth(endpointID, field string, plaintext []byte) ([]byte, error) {
	aad, err := oauthAAD(endpointID, field)
	if err != nil {
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.unlocked || v.oauthAEAD == nil {
		return nil, domain.ErrVaultLocked
	}
	return sealEnvelope(v.oauthAEAD, aad, plaintext), nil
}

// DecryptOAuth decrypts OAuth state/token material encrypted by EncryptOAuth.
func (v *Vault) DecryptOAuth(endpointID, field string, blob []byte) ([]byte, error) {
	aad, err := oauthAAD(endpointID, field)
	if err != nil {
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.unlocked || v.oauthAEAD == nil {
		return nil, domain.ErrVaultLocked
	}
	return openEnvelope(v.oauthAEAD, aad, blob)
}

// EncryptCredentials JSON-encodes creds and encrypts them bound to endpointID.
func (v *Vault) EncryptCredentials(endpointID string, creds domain.EndpointCredentials) ([]byte, error) {
	// #nosec G117 -- serialized strictly in memory before immediate AES-256-GCM Vault encryption and zeroing
	raw, err := json.Marshal(creds)
	if err != nil {
		return nil, fmt.Errorf("marshal credentials: %w", err)
	}
	defer clear(raw)

	return v.EncryptField(endpointID, "credentials", raw)
}

// DecryptCredentials decrypts and unmarshals EndpointCredentials bound to endpointID.
func (v *Vault) DecryptCredentials(endpointID string, blob []byte) (domain.EndpointCredentials, error) {
	var creds domain.EndpointCredentials
	raw, err := v.DecryptField(endpointID, "credentials", blob)
	if err != nil {
		return creds, err
	}
	defer clear(raw)

	if err := json.Unmarshal(raw, &creds); err != nil {
		return domain.EndpointCredentials{}, fmt.Errorf("unmarshal credentials: %w", err)
	}
	return creds, nil
}

// SignPlan returns the hex-encoded HMAC-SHA256 signature of payload using planKey.
// Returns an empty string if the vault is locked.
func (v *Vault) SignPlan(payload []byte) string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.unlocked || len(v.planKey) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, v.planKey)
	_, _ = mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyPlan validates sigHex against payload in constant time using planKey.
func (v *Vault) VerifyPlan(payload []byte, sigHex string) bool {
	if sigHex == "" {
		return false
	}
	got, err := hex.DecodeString(sigHex)
	if err != nil || len(got) != sha256.Size {
		return false
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.unlocked || len(v.planKey) == 0 {
		return false
	}

	mac := hmac.New(sha256.New, v.planKey)
	_, _ = mac.Write(payload)
	expected := mac.Sum(nil)
	return subtle.ConstantTimeCompare(expected, got) == 1
}

// Lock zeroizes all in-memory key material and transitions the vault to locked state.
func (v *Vault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()

	clear(v.credKey)
	clear(v.planKey)
	clear(v.oauthKey)
	v.credKey = nil
	v.planKey = nil
	v.oauthKey = nil
	v.credAEAD = nil
	v.oauthAEAD = nil
	v.unlocked = false
}

// IsUnlocked reports whether the vault holds active key material.
func (v *Vault) IsUnlocked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.unlocked
}

// KeyPath returns the backing key file path, or empty string for in-memory vaults.
func (v *Vault) KeyPath() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.keyPath
}

// GenerateRandomToken returns a cryptographically random hex-encoded token of nBytes entropy.
func GenerateRandomToken(nBytes int) (string, error) {
	if nBytes <= 0 {
		return "", fmt.Errorf("%w: token length must be positive", domain.ErrInvalidInput)
	}
	buf := make([]byte, nBytes)
	defer clear(buf)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
