package kuid

import (
	"crypto/rand"
	"encoding/base64"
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

var base64HexEncoding = base64.NewEncoding("-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz").WithPadding(base64.NoPadding)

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

// Bytes returns the full raw bytes
func (u UID) Bytes() []byte {
	return u.u[:]
}

// Base64 returns the full raw bytes encoded in unpadded base64hex
func (u UID) Base64() string {
	return base64HexEncoding.EncodeToString(u.u[:])
}
