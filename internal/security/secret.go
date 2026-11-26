package security

import (
	"encoding"
	"encoding/json"
	"fmt"
	"log/slog"
)

const redactedValue = "[REDACTED]"

var (
	_ fmt.Stringer           = SecretString{}
	_ fmt.GoStringer         = SecretString{}
	_ slog.LogValuer         = SecretString{}
	_ json.Marshaler         = SecretString{}
	_ encoding.TextMarshaler = SecretString{}
)

// SecretString wraps a sensitive string so formatting, logging, and serialization
// always emit "[REDACTED]" unless Expose is called explicitly.
type SecretString struct {
	value string
}

// NewSecret wraps raw secret text in a SecretString.
func NewSecret(s string) SecretString {
	return SecretString{value: s}
}

// Expose returns the underlying raw secret value.
func (s SecretString) Expose() string {
	return s.value
}

// IsEmpty reports whether the wrapped secret is empty.
func (s SecretString) IsEmpty() bool {
	return s.value == ""
}

// String implements fmt.Stringer.
func (s SecretString) String() string {
	return redactedValue
}

// GoString implements fmt.GoStringer.
func (s SecretString) GoString() string {
	return redactedValue
}

// LogValue implements slog.LogValuer.
func (s SecretString) LogValue() slog.Value {
	return slog.StringValue(redactedValue)
}

// MarshalJSON implements json.Marshaler.
func (s SecretString) MarshalJSON() ([]byte, error) {
	return []byte(`"` + redactedValue + `"`), nil
}

// MarshalText implements encoding.TextMarshaler.
func (s SecretString) MarshalText() ([]byte, error) {
	return []byte(redactedValue), nil
}
