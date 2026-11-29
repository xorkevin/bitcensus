package kuid

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"time"

	"xorkevin.dev/kerrors"
)

// ErrRand is returned when failing to read random bytes
var ErrRand errRand

type (
	errRand struct{}
)

func (e errRand) Error() string {
	return "Error reading rand"
}

var (
	base64HexEncoding = base64.NewEncoding("-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz").WithPadding(base64.NoPadding)
	base32HexEncoding = base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)
)

type (
	// UID is a time orderable universally unique identifier
	UID struct {
		u [16]byte
	}
)

// New creates a new [UID]
func New() (*UID, error) {
	u := &UID{}
	_, err := rand.Read(u.u[6:])
	if err != nil {
		return nil, kerrors.WithKind(err, ErrRand, "Failed reading crypto/rand")
	}
	now := uint64(time.Now().Round(0).UnixMilli())
	u.u[0] = byte(now >> 40)
	u.u[1] = byte(now >> 32)
	u.u[2] = byte(now >> 24)
	u.u[3] = byte(now >> 16)
	u.u[4] = byte(now >> 8)
	u.u[5] = byte(now)
	return u, nil
}

// Array returns the byte array
func (u UID) Array() [16]byte {
	return u.u
}

// Bytes returns the full raw bytes
func (u UID) Bytes() []byte {
	return u.u[:]
}

// Base64 returns the full raw bytes encoded in unpadded base64hex
func (u UID) Base64() string {
	return base64HexEncoding.EncodeToString(u.u[:])
}

// Base32 returns the full raw bytes encoded in base32 hex
func (u UID) Base32Hex() string {
	return base32HexEncoding.EncodeToString(u.u[:])
}

// Hex returns the full raw bytes encoded in hex
func (u UID) Hex() string {
	return hex.EncodeToString(u.u[:])
}
