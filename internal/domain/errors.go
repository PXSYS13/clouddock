package domain

import "errors"

var (
	ErrNotFound             = errors.New("resource not found")
	ErrAlreadyExists        = errors.New("resource already exists")
	ErrInvalidInput         = errors.New("invalid input")
	ErrPathTraversal        = errors.New("path traversal detected")
	ErrConflict             = errors.New("sync conflict detected")
	ErrNetGuardBlocked      = errors.New("outbound connection blocked by NetGuard")
	ErrLastCopyProtected    = errors.New("cannot delete last remaining copy without explicit override")
	ErrSurvivingCopyGone    = errors.New("surviving copy verification failed before delete")
	ErrConfirmTokenInvalid  = errors.New("confirmation token is invalid or expired")
	ErrVaultLocked          = errors.New("credential vault is locked")
	ErrUnsupported          = errors.New("operation not supported by provider")
	ErrHostKeyMismatch      = errors.New("SFTP host key fingerprint mismatch")
	ErrHostKeyUntrusted     = errors.New("SFTP host key is not yet trusted")
	ErrSafetyValveTriggered = errors.New("mirror safety valve triggered")
)
