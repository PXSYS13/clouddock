package security

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// NewPinnedTLSConfig builds a TLS 1.2+ config for serverName.
// When pinnedCertSHA256 is non-empty, leaf certificate SHA-256 fingerprint is verified
// in constant time via VerifyConnection (which runs on both full and resumed sessions)
// with TLS session tickets disabled.
func NewPinnedTLSConfig(serverName, pinnedCertSHA256 string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: strings.TrimSpace(serverName),
	}

	pin := strings.TrimSpace(pinnedCertSHA256)
	if pin == "" {
		return cfg, nil
	}

	expected, err := parseSHA256Fingerprint(pin)
	if err != nil {
		return nil, err
	}

	cfg.SessionTicketsDisabled = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("tls peer presented no certificate")
		}
		sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(sum[:], expected) != 1 {
			return fmt.Errorf("tls certificate SHA-256 pin mismatch")
		}
		return nil
	}

	return cfg, nil
}

func parseSHA256Fingerprint(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	s = strings.NewReplacer(":", "", " ", "", "\t", "").Replace(s)

	decoded, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid SHA-256 certificate fingerprint hex", domain.ErrInvalidInput)
	}
	if len(decoded) != sha256.Size {
		return nil, fmt.Errorf("%w: SHA-256 fingerprint must be %d bytes, got %d", domain.ErrInvalidInput, sha256.Size, len(decoded))
	}
	return decoded, nil
}
