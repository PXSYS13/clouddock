package sftp

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/PXSYS13/clouddock/internal/domain"
)

const defaultProbeTimeout = 15 * time.Second

var errHostKeyProbeCaptured = errors.New("sftp host key probe captured")

// PinnedHostKeyCallback returns an ssh.HostKeyCallback that strictly enforces
// a pinned SHA-256 host key fingerprint (and optional key type).
// It fails closed with domain.ErrHostKeyUntrusted if expectedFP is empty,
// and with domain.ErrHostKeyMismatch on any fingerprint or key-type mismatch.
func PinnedHostKeyCallback(expectedType, expectedFP string) ssh.HostKeyCallback {
	wantType := strings.TrimSpace(expectedType)
	wantFP := strings.TrimSpace(expectedFP)

	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if wantFP == "" {
			return fmt.Errorf("%w: host key fingerprint is required", domain.ErrHostKeyUntrusted)
		}
		if key == nil {
			return fmt.Errorf("%w: server presented nil host key", domain.ErrHostKeyMismatch)
		}

		actualType := key.Type()
		actualFP := ssh.FingerprintSHA256(key)

		if wantType != "" && subtle.ConstantTimeCompare([]byte(actualType), []byte(wantType)) != 1 {
			return fmt.Errorf("%w: key type got %q, expected %q", domain.ErrHostKeyMismatch, actualType, wantType)
		}
		if subtle.ConstantTimeCompare([]byte(actualFP), []byte(wantFP)) != 1 {
			return fmt.Errorf("%w: fingerprint got %q, expected %q", domain.ErrHostKeyMismatch, actualFP, wantFP)
		}
		return nil
	}
}

// ProbeHostKey performs an SSH key exchange with Auth: nil (zero credentials sent)
// and aborts immediately inside HostKeyCallback once the server's public key
// type and SHA-256 fingerprint are captured. Used for explicit TOFU onboarding.
func ProbeHostKey(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), addr string) (keyType, fingerprint string, err error) {
	if dial == nil {
		return "", "", fmt.Errorf("%w: dial function is required", domain.ErrInvalidInput)
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", "", fmt.Errorf("%w: probe address is required", domain.ErrInvalidInput)
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}

	rawConn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return "", "", fmt.Errorf("sftp probe dial %s: %w", addr, err)
	}
	defer func() { _ = rawConn.Close() }()

	timeout := defaultProbeTimeout
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
		if rem := time.Until(deadline); rem > 0 {
			timeout = rem
		}
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(timeout))
	}

	stopCancel := watchConnCancel(ctx, rawConn)
	defer stopCancel()

	var capturedType, capturedFP string
	cfg := &ssh.ClientConfig{
		User:    "clouddock-probe",
		Auth:    nil,
		Timeout: timeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if key == nil {
				return errors.New("server presented nil host key")
			}
			capturedType = key.Type()
			capturedFP = ssh.FingerprintSHA256(key)
			return errHostKeyProbeCaptured
		},
	}

	sshConn, _, _, hsErr := ssh.NewClientConn(rawConn, addr, cfg)
	if sshConn != nil {
		_ = sshConn.Close()
	}

	if capturedFP != "" && errors.Is(hsErr, errHostKeyProbeCaptured) {
		return capturedType, capturedFP, nil
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	return "", "", fmt.Errorf("sftp host key probe failed: %w", hsErr)
}

func watchConnCancel(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	return func() {
		close(done)
	}
}
