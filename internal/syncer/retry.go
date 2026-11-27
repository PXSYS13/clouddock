package syncer

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// isNonRetryable reports whether err is permanent and must not be retried.
func isNonRetryable(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, domain.ErrPathTraversal) ||
		errors.Is(err, domain.ErrNetGuardBlocked) ||
		errors.Is(err, domain.ErrInvalidInput) ||
		errors.Is(err, domain.ErrUnsupported) ||
		errors.Is(err, domain.ErrHostKeyMismatch) ||
		errors.Is(err, domain.ErrHostKeyUntrusted) ||
		errors.Is(err, domain.ErrVaultLocked) ||
		errors.Is(err, domain.ErrConfirmTokenInvalid) ||
		errors.Is(err, domain.ErrLastCopyProtected)
}

// withRetry executes fn up to maxRetries+1 total attempts with exponential backoff and jitter.
// Permanent errors and parent context cancellation stop immediately without sleeping.
func withRetry(
	ctx context.Context,
	maxRetries int,
	baseDelay, maxDelay time.Duration,
	fn func() error,
) error {
	if maxRetries < 0 {
		maxRetries = 0
	}
	if baseDelay <= 0 {
		baseDelay = 25 * time.Millisecond
	}
	if maxDelay < baseDelay {
		maxDelay = baseDelay
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		err := fn()
		if err == nil {
			return nil
		}
		lastErr = err

		if isNonRetryable(err) || ctx.Err() != nil {
			return err
		}
		if attempt == maxRetries {
			break
		}

		delay := backoffWithJitter(attempt, baseDelay, maxDelay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return lastErr
}

func backoffWithJitter(attempt int, baseDelay, maxDelay time.Duration) time.Duration {
	shift := attempt
	if shift > 16 {
		shift = 16
	}
	delay := baseDelay << shift
	if delay <= 0 || delay > maxDelay {
		delay = maxDelay
	}
	// Equal jitter in [delay/2, delay].
	half := delay / 2
	if half <= 0 {
		return delay
	}
	// #nosec G404 -- non-cryptographic retry backoff jitter
	return half + time.Duration(rand.Int64N(int64(half)+1))
}
