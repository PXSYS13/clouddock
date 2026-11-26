package crypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"

	"github.com/PXSYS13/clouddock/internal/domain"
)

const (
	// HeaderMagic identifies CloudDock encrypted containers (version 1).
	HeaderMagic = "CDCRYPT1"

	magicSize      = 8
	fileSaltSize   = 16
	baseNonceSize  = 12
	HeaderSize     = magicSize + fileSaltSize + baseNonceSize // 36 bytes
	ChunkPlainSize = 64 * 1024                                // 64 KiB
	TagSize        = 16                                       // AES-256-GCM tag size
	ChunkEncSize   = ChunkPlainSize + TagSize                 // 65552 bytes

	hkdfFileInfo = "clouddock/crypt/file/v1"
)

var (
	// ErrInvalidHeader indicates a missing/invalid CDCRYPT1 header or truncated file.
	ErrInvalidHeader = errors.New("crypt: invalid encrypted file header")
	// ErrAuthFailed indicates AES-256-GCM authentication failure (tampering, wrong key, or truncation).
	ErrAuthFailed = errors.New("crypt: chunk authentication failed")
)

type fileHeader struct {
	fileSalt  [fileSaltSize]byte
	baseNonce [baseNonceSize]byte
}

// EncryptedSize returns the exact encrypted byte size for a plaintext file of plainSize bytes.
// Empty files (plainSize == 0) still carry one authenticated 0-byte final chunk (52 bytes total).
func EncryptedSize(plainSize int64) int64 {
	if plainSize < 0 {
		return -1
	}
	if plainSize == 0 {
		return HeaderSize + TagSize
	}
	chunks := (plainSize-1)/ChunkPlainSize + 1
	return HeaderSize + plainSize + chunks*TagSize
}

// DecryptedSize returns the exact plaintext byte size for an encrypted container of encSize bytes.
func DecryptedSize(encSize int64) (int64, error) {
	if encSize < HeaderSize+TagSize {
		return 0, fmt.Errorf("%w: size %d smaller than minimum %d", ErrInvalidHeader, encSize, HeaderSize+TagSize)
	}
	body := encSize - HeaderSize
	if body == TagSize {
		return 0, nil
	}
	fullChunks := body / ChunkEncSize
	rem := body % ChunkEncSize
	if rem == 0 {
		return fullChunks * ChunkPlainSize, nil
	}
	if rem <= TagSize {
		return 0, fmt.Errorf("%w: invalid trailing chunk size %d", ErrInvalidHeader, rem)
	}
	return fullChunks*ChunkPlainSize + (rem - TagSize), nil
}

func deriveFileAEAD(dataRootKey, fileSalt []byte) (cipher.AEAD, []byte, error) {
	fileKey, err := hkdf.Key(sha256.New, dataRootKey, fileSalt, hkdfFileInfo, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("crypt: derive file key: %w", err)
	}
	block, err := aes.NewCipher(fileKey)
	if err != nil {
		clear(fileKey)
		return nil, nil, fmt.Errorf("crypt: init aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		clear(fileKey)
		return nil, nil, fmt.Errorf("crypt: init gcm: %w", err)
	}
	return aead, fileKey, nil
}

func chunkNonce(baseNonce [baseNonceSize]byte, chunkIdx uint64) [baseNonceSize]byte {
	var nonce [baseNonceSize]byte
	copy(nonce[:], baseNonce[:])
	var idx [8]byte
	binary.BigEndian.PutUint64(idx[:], chunkIdx)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= idx[i]
	}
	return nonce
}

func chunkAAD(chunkIdx uint64, final bool) [9]byte {
	var aad [9]byte
	binary.BigEndian.PutUint64(aad[:8], chunkIdx)
	if final {
		aad[8] = 0x01
	}
	return aad
}

func encodeHeader(h fileHeader) [HeaderSize]byte {
	var raw [HeaderSize]byte
	copy(raw[0:magicSize], HeaderMagic)
	copy(raw[magicSize:magicSize+fileSaltSize], h.fileSalt[:])
	copy(raw[magicSize+fileSaltSize:HeaderSize], h.baseNonce[:])
	return raw
}

func readHeader(r io.Reader) (fileHeader, error) {
	var raw [HeaderSize]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return fileHeader{}, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
	}
	if !bytes.Equal(raw[:magicSize], []byte(HeaderMagic)) {
		return fileHeader{}, fmt.Errorf("%w: bad magic", ErrInvalidHeader)
	}
	var h fileHeader
	copy(h.fileSalt[:], raw[magicSize:magicSize+fileSaltSize])
	copy(h.baseNonce[:], raw[magicSize+fileSaltSize:HeaderSize])
	return h, nil
}

// readFullOrEOF fills dst up to len(dst), returning io.EOF only when fewer bytes remain.
func readFullOrEOF(r io.Reader, dst []byte) (int, error) {
	total := 0
	for total < len(dst) {
		n, err := r.Read(dst[total:])
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, io.EOF
			}
			return total, err
		}
	}
	return total, nil
}

// encryptReader streams a CDCRYPT1 header followed by AES-256-GCM 64 KiB chunks.
// A 1-byte plaintext lookahead guarantees finalFlag=0x01 lands on the exact final chunk,
// even when plaintext length is an exact multiple of 64 KiB, with zero wasted empty chunks.
type encryptReader struct {
	src            io.Reader
	hasher         hash.Hash
	expectedSHA256 string
	plainBytes     int64

	aead       cipher.AEAD
	fileKey    []byte
	baseNonce  [baseNonceSize]byte
	chunkIdx   uint64
	hasPending bool
	pending    byte
	srcEOF     bool
	done       bool

	outBuf []byte
	inBuf  []byte
	ctBuf  []byte
}

func newEncryptReader(src io.Reader, dataRootKey []byte, expectedSHA256 string) (*encryptReader, error) {
	var hdr fileHeader
	if _, err := rand.Read(hdr.fileSalt[:]); err != nil {
		return nil, fmt.Errorf("crypt: generate file salt: %w", err)
	}
	if _, err := rand.Read(hdr.baseNonce[:]); err != nil {
		return nil, fmt.Errorf("crypt: generate base nonce: %w", err)
	}
	aead, fileKey, err := deriveFileAEAD(dataRootKey, hdr.fileSalt[:])
	if err != nil {
		return nil, err
	}

	rawHdr := encodeHeader(hdr)
	out := make([]byte, HeaderSize)
	copy(out, rawHdr[:])

	return &encryptReader{
		src:            src,
		hasher:         sha256.New(),
		expectedSHA256: strings.TrimSpace(expectedSHA256),
		aead:           aead,
		fileKey:        fileKey,
		baseNonce:      hdr.baseNonce,
		outBuf:         out,
		inBuf:          make([]byte, ChunkPlainSize+1),
		ctBuf:          make([]byte, 0, ChunkEncSize),
	}, nil
}

func (e *encryptReader) Read(p []byte) (int, error) {
	for len(e.outBuf) == 0 {
		if e.done {
			return 0, io.EOF
		}
		if err := e.encryptNextChunk(); err != nil {
			e.zeroize()
			return 0, err
		}
	}
	n := copy(p, e.outBuf)
	e.outBuf = e.outBuf[n:]
	if len(e.outBuf) == 0 && e.done {
		e.zeroize()
	}
	return n, nil
}

func (e *encryptReader) encryptNextChunk() error {
	start := 0
	if e.hasPending {
		e.inBuf[0] = e.pending
		start = 1
		e.hasPending = false
	}

	var readN int
	var readErr error
	if !e.srcEOF {
		readN, readErr = readFullOrEOF(e.src, e.inBuf[start:])
		if readN > 0 {
			_, _ = e.hasher.Write(e.inBuf[start : start+readN])
			e.plainBytes += int64(readN)
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		if errors.Is(readErr, io.EOF) {
			e.srcEOF = true
		}
	}

	total := start + readN
	var plain []byte
	isFinal := false
	if total > ChunkPlainSize {
		plain = e.inBuf[:ChunkPlainSize]
		e.pending = e.inBuf[ChunkPlainSize]
		e.hasPending = true
	} else {
		plain = e.inBuf[:total]
		isFinal = true
	}

	if isFinal {
		if e.expectedSHA256 != "" {
			gotHex := hex.EncodeToString(e.hasher.Sum(nil))
			if !strings.EqualFold(e.expectedSHA256, gotHex) {
				e.done = true
				return fmt.Errorf("%w: crypt put sha256 mismatch: got %s, expected %s",
					domain.ErrInvalidInput, gotHex, e.expectedSHA256)
			}
		}
		e.done = true
	}

	nonce := chunkNonce(e.baseNonce, e.chunkIdx)
	aad := chunkAAD(e.chunkIdx, isFinal)
	e.ctBuf = e.aead.Seal(e.ctBuf[:0], nonce[:], plain, aad[:])
	e.outBuf = e.ctBuf
	e.chunkIdx++
	return nil
}

func (e *encryptReader) plainSHA256() string {
	return hex.EncodeToString(e.hasher.Sum(nil))
}

func (e *encryptReader) zeroize() {
	if e.fileKey != nil {
		clear(e.fileKey)
		e.fileKey = nil
	}
	if e.inBuf != nil {
		clear(e.inBuf[:cap(e.inBuf)])
	}
	e.pending = 0
	e.hasPending = false
}

// decryptReader verifies and streams plaintext chunks from an underlying ciphertext ReadCloser.
type decryptReader struct {
	rc         io.ReadCloser
	aead       cipher.AEAD
	fileKey    []byte
	baseNonce  [baseNonceSize]byte
	chunkIdx   uint64
	hasPending bool
	pending    byte
	srcEOF     bool
	seenFinal  bool
	closed     bool

	outBuf []byte
	inBuf  []byte
	ptBuf  []byte
}

func newDecryptReader(rc io.ReadCloser, dataRootKey []byte) (*decryptReader, error) {
	hdr, err := readHeader(rc)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	return newDecryptReaderFromHeader(rc, dataRootKey, hdr, 0)
}

func newDecryptReaderFromHeader(rc io.ReadCloser, dataRootKey []byte, hdr fileHeader, startChunk uint64) (*decryptReader, error) {
	aead, fileKey, err := deriveFileAEAD(dataRootKey, hdr.fileSalt[:])
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	return &decryptReader{
		rc:        rc,
		aead:      aead,
		fileKey:   fileKey,
		baseNonce: hdr.baseNonce,
		chunkIdx:  startChunk,
		inBuf:     make([]byte, ChunkEncSize+1),
		ptBuf:     make([]byte, 0, ChunkPlainSize),
	}, nil
}

func (d *decryptReader) Read(p []byte) (int, error) {
	if d.closed {
		return 0, io.ErrClosedPipe
	}
	for len(d.outBuf) == 0 {
		if d.seenFinal {
			return 0, io.EOF
		}
		if err := d.decryptNextChunk(); err != nil {
			return 0, err
		}
		if len(d.outBuf) == 0 && d.seenFinal {
			return 0, io.EOF
		}
	}
	n := copy(p, d.outBuf)
	d.outBuf = d.outBuf[n:]
	return n, nil
}

func (d *decryptReader) decryptNextChunk() error {
	start := 0
	if d.hasPending {
		d.inBuf[0] = d.pending
		start = 1
		d.hasPending = false
	}

	var readN int
	var readErr error
	if !d.srcEOF {
		readN, readErr = readFullOrEOF(d.rc, d.inBuf[start:])
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		if errors.Is(readErr, io.EOF) {
			d.srcEOF = true
		}
	}

	total := start + readN
	if total == 0 {
		return fmt.Errorf("%w: unexpected EOF before final chunk", ErrAuthFailed)
	}
	if total < TagSize {
		return fmt.Errorf("%w: truncated chunk %d (%d bytes)", ErrAuthFailed, d.chunkIdx, total)
	}

	var ct []byte
	isFinal := false
	if total > ChunkEncSize {
		ct = d.inBuf[:ChunkEncSize]
		d.pending = d.inBuf[ChunkEncSize]
		d.hasPending = true
	} else {
		ct = d.inBuf[:total]
		isFinal = true
	}

	nonce := chunkNonce(d.baseNonce, d.chunkIdx)
	aad := chunkAAD(d.chunkIdx, isFinal)
	pt, err := d.aead.Open(d.ptBuf[:0], nonce[:], ct, aad[:])
	if err != nil {
		return fmt.Errorf("%w: chunk %d: %v", ErrAuthFailed, d.chunkIdx, err)
	}
	if d.chunkIdx > 0 && len(pt) == 0 {
		return fmt.Errorf("%w: unexpected empty non-initial chunk %d", ErrAuthFailed, d.chunkIdx)
	}

	d.ptBuf = pt
	d.outBuf = d.ptBuf
	d.chunkIdx++
	if isFinal {
		d.seenFinal = true
	}
	return nil
}

func (d *decryptReader) zeroize() {
	if d.fileKey != nil {
		clear(d.fileKey)
		d.fileKey = nil
	}
	if d.ptBuf != nil {
		clear(d.ptBuf[:cap(d.ptBuf)])
		d.ptBuf = nil
	}
	d.outBuf = nil
}

func (d *decryptReader) Close() error {
	d.closed = true
	d.zeroize()
	if d.rc != nil {
		return d.rc.Close()
	}
	return nil
}
