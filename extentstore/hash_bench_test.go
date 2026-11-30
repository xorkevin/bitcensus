package extentstore

import (
	"crypto/rand"
	"testing"

	"github.com/zeebo/xxh3"
	"golang.org/x/crypto/blake2b"
)

const payloadSize = 2 * 1024 * 1024 // 2 MB

func generatePayload(b *testing.B) []byte {
	b.Helper()
	data := make([]byte, payloadSize)
	if _, err := rand.Read(data); err != nil {
		b.Fatalf("Failed to generate random data: %v", err)
	}
	return data
}

func BenchmarkBLAKE2b_256(b *testing.B) {
	data := generatePayload(b)
	b.SetBytes(payloadSize)
	b.ReportAllocs()

	for b.Loop() {
		_ = blake2b.Sum256(data)
	}
}

func BenchmarkBLAKE2b_512(b *testing.B) {
	data := generatePayload(b)
	b.SetBytes(payloadSize)
	b.ReportAllocs()

	for b.Loop() {
		_ = blake2b.Sum512(data)
	}
}

func BenchmarkXXH3(b *testing.B) {
	data := generatePayload(b)
	b.SetBytes(payloadSize)
	b.ReportAllocs()

	for b.Loop() {
		_ = xxh3.Hash(data)
	}
}

func BenchmarkXXH128(b *testing.B) {
	data := generatePayload(b)
	b.SetBytes(payloadSize)
	b.ReportAllocs()

	for b.Loop() {
		_ = xxh3.Hash128(data)
	}
}
