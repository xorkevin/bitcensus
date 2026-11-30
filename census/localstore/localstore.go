package localstore

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"

	"xorkevin.dev/bitcensus/chunkstore"
	"xorkevin.dev/bitcensus/util/kuid"
	"xorkevin.dev/kerrors"
	"xorkevin.dev/kfs"
	"xorkevin.dev/klog"
)

type InPlaceFSStore struct {
	l             *klog.LevelLogger
	parityChunkFS fs.FS
}

func NewInPlaceFSStore(log klog.Logger, parityChunkFS fs.FS) *InPlaceFSStore {
	return &InPlaceFSStore{
		l:             klog.NewLevelLogger(log),
		parityChunkFS: parityChunkFS,
	}
}

var byteToHexTable [256]string

func init() {
	for i := range 256 {
		byteToHexTable[i] = hex.EncodeToString([]byte{byte(i)})
	}
}

func byteToHex(b byte) string {
	return byteToHexTable[b]
}

func extentPath(ns string, extentID kuid.UID) string {
	return path.Join(
		ns,
		byteToHex(extentID.Array()[14]),
		byteToHex(extentID.Array()[15]),
		extentID.Hex(),
	)
}

func chunkPath(id chunkstore.ChunkID, tmp bool) string {
	if tmp {
		return path.Join(
			id.NS,
			byteToHex(id.ExtentID.Array()[14]),
			byteToHex(id.ExtentID.Array()[15]),
			id.ExtentID.Hex(),
			byteToHex(id.Idx)+".tmp",
		)
	}
	return path.Join(
		id.NS,
		byteToHex(id.ExtentID.Array()[14]),
		byteToHex(id.ExtentID.Array()[15]),
		id.ExtentID.Hex(),
		byteToHex(id.Idx),
	)
}

func (s *InPlaceFSStore) putChunk(ctx context.Context, id chunkstore.ChunkID, in []byte, repair bool) error {
	if !id.Parity {
		if !repair {
			return nil
		}
		// TODO: implement data block writes in-place for repairs
		return nil
	}

	chunkfpath := chunkPath(id, false)
	tmpchunkfpath := chunkPath(id, true)
	abschunkfpath, err := kfs.FullFilePath(s.parityChunkFS, chunkfpath)
	if err != nil {
		return kerrors.WithMsg(err, "Failed computing chunk file abs path")
	}
	abstmpchunkfpath, err := kfs.FullFilePath(s.parityChunkFS, tmpchunkfpath)
	if err != nil {
		return kerrors.WithMsg(err, "Failed computing tmp chunk file abs path")
	}
	if err := kfs.WriteFile(s.parityChunkFS, tmpchunkfpath, in, 0o666); err != nil {
		return kerrors.WithMsg(err, "Failed writing tmp chunk file")
	}
	tmpFileExists := true
	defer func() {
		if tmpFileExists {
			if err := kfs.Remove(s.parityChunkFS, tmpchunkfpath); err != nil {
				s.l.Err(ctx, kerrors.WithMsg(err, "Failed to remove tmp chunk file"),
					klog.AString("tmpchunkfpath", tmpchunkfpath),
				)
			}
		}
	}()
	if err := os.Rename(abstmpchunkfpath, abschunkfpath); err != nil {
		return kerrors.WithMsg(err, "Failed to promote tmp chunk file to chunk file")
	}
	tmpFileExists = false
	return nil
}

func (s *InPlaceFSStore) Put(ctx context.Context, chunks []chunkstore.PutChunkArgs) error {
	for _, i := range chunks {
		if err := s.putChunk(ctx, i.ID, i.Data, i.Repair); err != nil {
			return err
		}
	}
	return nil
}

func (s *InPlaceFSStore) Get(ctx context.Context, id chunkstore.ChunkID, out []byte) (chunkstore.GetChunkMeta, error) {
	if !id.Parity {
		// out must be the exact chunk size as a simplification for local
		// filesystem storage
		size := 0
		// TODO: attempt to read chunk size in-place from original data at offset

		// zero out remaining bytes so that encoding produces correct parity
		clear(out[size:])
		return chunkstore.GetChunkMeta{
			Size: uint32(size),
		}, nil
	}

	chunkfpath := chunkPath(id, false)
	info, err := fs.Stat(s.parityChunkFS, chunkfpath)
	if err != nil {
		return chunkstore.GetChunkMeta{}, kerrors.WithMsg(err, "Failed to stat chunk file")
	}
	size := info.Size()
	if size > int64(len(out)) {
		return chunkstore.GetChunkMeta{}, kerrors.WithMsg(nil, "Chunk size exceeds output buffer size")
	}
	f, err := s.parityChunkFS.Open(chunkfpath)
	if err != nil {
		return chunkstore.GetChunkMeta{}, kerrors.WithMsg(err, "Failed to open chunk file")
	}
	defer func() {
		if err := f.Close(); err != nil {
			s.l.Err(ctx, kerrors.WithMsg(err, "Failed to close chunk file"),
				klog.AString("chunkfpath", chunkfpath),
			)
		}
	}()
	if _, err := io.ReadFull(f, out); err != nil {
		isEOF := errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
		if !isEOF {
			return chunkstore.GetChunkMeta{}, kerrors.WithMsg(err, "Failed to read chunk file")
		}
	}
	return chunkstore.GetChunkMeta{
		Size: uint32(size),
	}, nil
}

func (s *InPlaceFSStore) Delete(ctx context.Context, id chunkstore.ChunkID) error {
	if !id.Parity {
		// ignore deleting in-place data chunks
		return nil
	}

	chunkfpath := chunkPath(id, false)
	tmpchunkfpath := chunkPath(id, true)
	if err := kfs.Remove(s.parityChunkFS, chunkfpath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return kerrors.WithMsg(err, "Failed to remove chunk file")
	}
	if err := kfs.Remove(s.parityChunkFS, tmpchunkfpath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return kerrors.WithMsg(err, "Failed to remove chunk file")
	}
	return nil
}

func (s *InPlaceFSStore) DeleteExtent(ctx context.Context, ns string, extentID kuid.UID) error {
	extentdirpath := extentPath(ns, extentID)
	entries, err := fs.ReadDir(s.parityChunkFS, extentdirpath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return kerrors.WithMsg(err, "Failed to read extent dir")
	}
	for _, i := range entries {
		extentdirentry := path.Join(extentdirpath, i.Name())
		if err := kfs.Remove(s.parityChunkFS, extentdirentry); err != nil {
			return kerrors.WithMsg(err, "Failed to remove extent dir entry")
		}
	}
	if err := kfs.Remove(s.parityChunkFS, extentdirpath); err != nil {
		return kerrors.WithMsg(err, "Failed to remove extent dir")
	}
	return nil
}
