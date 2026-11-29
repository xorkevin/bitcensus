package chunkstore

import (
	"context"

	"github.com/zeebo/xxh3"
	"xorkevin.dev/bitcensus/util/kuid"
)

type (
	ChunkID struct {
		NS       string
		ExtentID kuid.UID
		Idx      uint8
	}

	PutChunkMeta struct {
		Size     uint32
		Checksum [16]byte
	}

	GetChunkMeta struct {
		Size uint32
	}

	Store interface {
		Put(ctx context.Context, id ChunkID, meta PutChunkMeta, in []byte, repair bool) error
		Get(ctx context.Context, id ChunkID, out []byte) (GetChunkMeta, error)
		Delete(ctx context.Context, id ChunkID) error
		DeleteExtent(ctx context.Context, ns string, extentID kuid.UID) error
	}
)

func HashChunk(buf []byte) [16]byte {
	return xxh3.Hash128(buf).Bytes()
}
