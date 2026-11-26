package dropbox

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/PXSYS13/clouddock/internal/domain"
)

const contentHashBlockSize = 4 * 1024 * 1024 // 4 MiB per Dropbox content_hash spec.

// ComputeContentHash computes the exact Dropbox content_hash:
// split the stream into 4 MiB blocks, SHA-256 each block, concatenate raw 32-byte
// digests, and return the hex-encoded SHA-256 of that concatenation.
func ComputeContentHash(r io.Reader) (string, error) {
	if r == nil {
		return "", fmt.Errorf("%w: reader is nil", domain.ErrInvalidInput)
	}

	outer := sha256.New()
	block := sha256.New()
	buf := make([]byte, 32*1024)
	var sum [sha256.Size]byte

	for {
		block.Reset()
		n, err := io.CopyBuffer(block, io.LimitReader(r, contentHashBlockSize), buf)
		if err != nil {
			return "", err
		}
		if n == 0 {
			break
		}
		outer.Write(block.Sum(sum[:0]))
		if n < contentHashBlockSize {
			break
		}
	}

	return hex.EncodeToString(outer.Sum(nil)), nil
}
