package onedrive

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash"
	"io"

	"github.com/PXSYS13/clouddock/internal/domain"
)

const (
	// QuickXorSize is the digest length of Microsoft QuickXorHash in bytes (160 bits).
	QuickXorSize = 20
	// QuickXorBlockSize is the nominal block size reported by hash.Hash.
	QuickXorBlockSize = 64

	quickXorWidthBits = 160
	quickXorShiftBits = 11
)

var _ hash.Hash = (*quickXorHash)(nil)

// quickXorHash implements Microsoft's 160-bit QuickXorHash algorithm used by OneDrive
// and SharePoint. Because gcd(11, 160) == 1 and bit positions repeat every 160 bytes,
// incoming bytes are XOR-folded into a 160-byte ring accumulator and shifted into the
// 20-byte output vector on Sum.
type quickXorHash struct {
	acc  [quickXorWidthBits]byte
	pos  int
	size uint64
}

// NewQuickXorHash returns a new hash.Hash computing Microsoft's QuickXorHash checksum.
func NewQuickXorHash() hash.Hash {
	return &quickXorHash{}
}

func (d *quickXorHash) Size() int      { return QuickXorSize }
func (d *quickXorHash) BlockSize() int { return QuickXorBlockSize }

func (d *quickXorHash) Reset() {
	clear(d.acc[:])
	d.pos = 0
	d.size = 0
}

func (d *quickXorHash) Write(p []byte) (int, error) {
	n := len(p)
	if n == 0 {
		return 0, nil
	}
	pos := d.pos
	for _, b := range p {
		d.acc[pos] ^= b
		pos++
		if pos == quickXorWidthBits {
			pos = 0
		}
	}
	d.pos = pos
	d.size += uint64(n)
	return n, nil
}

func (d *quickXorHash) Sum(in []byte) []byte {
	var out [QuickXorSize]byte
	bitPos := 0
	for i := range quickXorWidthBits {
		if v := d.acc[i]; v != 0 {
			byteIdx := bitPos >> 3
			bitOff := uint(bitPos & 7)
			out[byteIdx] ^= v << bitOff
			if bitOff != 0 {
				nextIdx := byteIdx + 1
				if nextIdx == QuickXorSize {
					nextIdx = 0
				}
				out[nextIdx] ^= v >> (8 - bitOff)
			}
		}
		bitPos += quickXorShiftBits
		if bitPos >= quickXorWidthBits {
			bitPos -= quickXorWidthBits
		}
	}

	var lenBytes [8]byte
	binary.LittleEndian.PutUint64(lenBytes[:], d.size)
	for i := range lenBytes {
		out[QuickXorSize-len(lenBytes)+i] ^= lenBytes[i]
	}

	return append(in, out[:]...)
}

// ComputeQuickXorHash computes the Microsoft QuickXorHash of r and returns it
// encoded as standard Base64, matching Microsoft Graph's file.hashes.quickXorHash.
func ComputeQuickXorHash(r io.Reader) (string, error) {
	if r == nil {
		return "", fmt.Errorf("%w: reader is nil", domain.ErrInvalidInput)
	}
	h := NewQuickXorHash()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}
