package chunkstore

import (
	"context"

	"xorkevin.dev/bitcensus/util/kuid"
)

type (
	ChunkID struct {
		NS       string
		ExtentID kuid.UID
		Idx      uint8
	}

	ChunkMeta struct {
		Size     uint32
		Checksum [16]byte
	}

	Store interface {
		Put(ctx context.Context, id ChunkID, meta ChunkMeta, in []byte) error
		Get(ctx context.Context, id ChunkID, out []byte) (ChunkMeta, error)
		Delete(ctx context.Context, id ChunkID) error
	}
)
