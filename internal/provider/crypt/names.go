package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	FilenameEncryptionStandard = "standard"
	FilenameEncryptionOff      = "off"

	nameNonceSize   = 12
	nameAAD         = "name-v1"
	hkdfNameEncInfo = "clouddock/crypt/name-enc/v1"
	hkdfNameMACInfo = "clouddock/crypt/name-mac/v1"
)

var (
	nameEncoding   = base32.HexEncoding.WithPadding(base32.NoPadding)
	ErrInvalidName = errors.New("crypt: invalid encrypted filename")
)

type nameCipher struct {
	mode   string
	encKey []byte
	macKey []byte
	aead   cipher.AEAD
}

func newNameCipher(mode string, nameKey []byte) (*nameCipher, error) {
	switch mode {
	case "", FilenameEncryptionStandard:
		mode = FilenameEncryptionStandard
	case FilenameEncryptionOff:
		return &nameCipher{mode: FilenameEncryptionOff}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported filename_encryption %q", domain.ErrInvalidInput, mode)
	}

	encKey, err := hkdf.Key(sha256.New, nameKey, nil, hkdfNameEncInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("crypt: derive name enc key: %w", err)
	}
	macKey, err := hkdf.Key(sha256.New, nameKey, nil, hkdfNameMACInfo, 32)
	if err != nil {
		clear(encKey)
		return nil, fmt.Errorf("crypt: derive name mac key: %w", err)
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		clear(encKey)
		clear(macKey)
		return nil, fmt.Errorf("crypt: init name aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		clear(encKey)
		clear(macKey)
		return nil, fmt.Errorf("crypt: init name gcm: %w", err)
	}
	return &nameCipher{
		mode:   mode,
		encKey: encKey,
		macKey: macKey,
		aead:   aead,
	}, nil
}

func (nc *nameCipher) zeroize() {
	if nc.encKey != nil {
		clear(nc.encKey)
		nc.encKey = nil
	}
	if nc.macKey != nil {
		clear(nc.macKey)
		nc.macKey = nil
	}
	nc.aead = nil
}

func (nc *nameCipher) deriveSegmentNonce(segment string) []byte {
	mac := hmac.New(sha256.New, nc.macKey)
	_, _ = mac.Write([]byte(segment))
	sum := mac.Sum(nil)
	return sum[:nameNonceSize]
}

// EncryptSegment deterministically encrypts a single path segment using SIV-like
// HMAC-SHA256-derived nonce + AES-256-GCM, encoded as lowercase unpadded base32hex.
func (nc *nameCipher) EncryptSegment(segment string) (string, error) {
	if nc.mode == FilenameEncryptionOff {
		return segment, nil
	}
	if nc.aead == nil || len(nc.encKey) == 0 || len(nc.macKey) == 0 {
		return "", fmt.Errorf("%w: cipher closed", domain.ErrInvalidInput)
	}
	if segment == "" {
		return "", fmt.Errorf("%w: empty segment", domain.ErrInvalidInput)
	}
	nonce := nc.deriveSegmentNonce(segment)
	ct := nc.aead.Seal(nil, nonce, []byte(segment), []byte(nameAAD))
	raw := make([]byte, 0, len(nonce)+len(ct))
	raw = append(raw, nonce...)
	raw = append(raw, ct...)
	encoded := strings.ToLower(nameEncoding.EncodeToString(raw))
	if len(encoded) > 255 {
		return "", fmt.Errorf("%w: encrypted segment exceeds 255 characters", domain.ErrInvalidInput)
	}
	return encoded, nil
}

// DecryptSegment decodes and authenticates a single encrypted path segment.
func (nc *nameCipher) DecryptSegment(encoded string) (string, error) {
	if nc.mode == FilenameEncryptionOff {
		if strings.ContainsAny(encoded, `/\`) {
			return "", fmt.Errorf("%w: segment contains path separator", ErrInvalidName)
		}
		validated, err := provider.ValidateRelPath(encoded)
		if err != nil || validated == "" || validated != encoded {
			return "", fmt.Errorf("%w: invalid segment: %v", ErrInvalidName, err)
		}
		return validated, nil
	}
	if nc.aead == nil || len(nc.encKey) == 0 || len(nc.macKey) == 0 {
		return "", fmt.Errorf("%w: cipher closed", domain.ErrInvalidInput)
	}
	if encoded == "" {
		return "", fmt.Errorf("%w: empty encoded segment", ErrInvalidName)
	}
	raw, err := nameEncoding.DecodeString(strings.ToUpper(encoded))
	if err != nil {
		return "", fmt.Errorf("%w: base32 decode: %v", ErrInvalidName, err)
	}
	if len(raw) < nameNonceSize+TagSize+1 {
		return "", fmt.Errorf("%w: ciphertext too short", ErrInvalidName)
	}
	nonce := raw[:nameNonceSize]
	ct := raw[nameNonceSize:]
	plain, err := nc.aead.Open(nil, nonce, ct, []byte(nameAAD))
	if err != nil {
		return "", fmt.Errorf("%w: gcm auth: %v", ErrInvalidName, err)
	}
	seg := string(plain)
	expectedNonce := nc.deriveSegmentNonce(seg)
	if !hmac.Equal(nonce, expectedNonce) {
		return "", fmt.Errorf("%w: non-canonical nonce", ErrInvalidName)
	}
	if strings.ContainsAny(seg, `/\`) {
		return "", fmt.Errorf("%w: decrypted segment contains path separator", ErrInvalidName)
	}
	validated, err := provider.ValidateRelPath(seg)
	if err != nil || validated == "" || validated != seg {
		return "", fmt.Errorf("%w: invalid decrypted segment: %v", ErrInvalidName, err)
	}
	return validated, nil
}

// EncryptRelPath encrypts each segment of a validated relative POSIX path independently.
func (nc *nameCipher) EncryptRelPath(rel string) (string, error) {
	if rel == "" || nc.mode == FilenameEncryptionOff {
		return rel, nil
	}
	parts := strings.Split(rel, "/")
	out := make([]string, len(parts))
	for i, seg := range parts {
		enc, err := nc.EncryptSegment(seg)
		if err != nil {
			return "", err
		}
		out[i] = enc
	}
	return strings.Join(out, "/"), nil
}

// DecryptRelPath decrypts each segment of a relative POSIX path independently.
func (nc *nameCipher) DecryptRelPath(encRel string) (string, error) {
	if encRel == "" || nc.mode == FilenameEncryptionOff {
		return encRel, nil
	}
	parts := strings.Split(encRel, "/")
	out := make([]string, len(parts))
	for i, seg := range parts {
		dec, err := nc.DecryptSegment(seg)
		if err != nil {
			return "", err
		}
		out[i] = dec
	}
	return strings.Join(out, "/"), nil
}
