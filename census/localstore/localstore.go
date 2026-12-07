package localstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"

	"xorkevin.dev/bitcensus/census/localfilemodel"
	"xorkevin.dev/bitcensus/chunkstore"
	"xorkevin.dev/bitcensus/util/kuid"
	"xorkevin.dev/kerrors"
	"xorkevin.dev/kfs"
)

type InPlaceFSStore struct {
	parityDirs map[string]fs.FS
	rootDirs   map[string]fs.FS
	model      localfilemodel.Repo
	workingBuf *bytes.Buffer
}

func NewInPlaceFSStore(parityDirs, rootDirs map[string]fs.FS, model localfilemodel.Repo) *InPlaceFSStore {
	return &InPlaceFSStore{
		parityDirs: parityDirs,
		rootDirs:   rootDirs,
		model:      model,
		workingBuf: &bytes.Buffer{},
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

func (s *InPlaceFSStore) readIntoWorkingBuf(fsys fs.FS, name string) (retErr error) {
	s.workingBuf.Reset()

	f, err := fsys.Open(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return kerrors.WithMsg(err, "Failed opening file")
	}
	defer func() {
		if err := f.Close(); err != nil {
			retErr = errors.Join(retErr, kerrors.WithMsg(err, "Failed closing file"))
		}
	}()

	_, err = s.workingBuf.ReadFrom(f)
	if err != nil {
		return kerrors.WithMsg(err, "Failed reading file")
	}
	return nil
}

func (s *InPlaceFSStore) putChunk(ctx context.Context, id chunkstore.ChunkID, in []byte, repair bool) (retErr error) {
	ext, err := s.model.GetExtentChunkConfig(ctx, id.NS, id.ExtentID)
	if err != nil {
		return kerrors.WithMsg(err, "Failed getting extent")
	}
	if len(in) != int(ext.ChunkSize) {
		return kerrors.WithMsg(nil, "Chunk size mismatch with original file extent")
	}
	if id.Idx < uint8(ext.DataChunks) {
		if !repair {
			return nil
		}
		rootDir, ok := s.rootDirs[id.NS]
		if !ok {
			return kerrors.WithMsg(nil, fmt.Sprintf("Unknown namespace: %s", id.NS))
		}
		fileExtent, err := s.model.GetFileExtentOffset(ctx, id.NS, id.ExtentID)
		if err != nil {
			return kerrors.WithMsg(err, "Failed getting file extent")
		}
		file, err := s.model.GetFileByID(ctx, id.NS, fileExtent.FileID)
		if err != nil {
			return kerrors.WithMsg(err, "Failed getting file of extent")
		}

		extentOffset := int64(id.Idx) * ext.ChunkSize
		if extentOffset >= ext.Size {
			return nil
		}
		fileOffset := fileExtent.Offset + extentOffset
		numWriteBytes := min(ext.ChunkSize, ext.Size-extentOffset)

		fileWriter, err := kfs.OpenFile(rootDir, file.Name, os.O_WRONLY, 0o666)
		if err != nil {
			return kerrors.WithMsg(err, "Failed opening file")
		}
		defer func() {
			if err := fileWriter.Close(); err != nil {
				retErr = errors.Join(retErr, kerrors.WithMsg(err, "Failed closing file"))
			}
		}()
		fileWriteSeeker, ok := fileWriter.(io.WriteSeeker)
		if !ok {
			return kerrors.WithMsg(nil, "FS file is not seekable")
		}
		if _, err := fileWriteSeeker.Seek(fileOffset, io.SeekStart); err != nil {
			return kerrors.WithMsg(err, "Failed seeking file")
		}
		if _, err := fileWriteSeeker.Write(in[:numWriteBytes]); err != nil {
			return kerrors.WithMsg(err, "Failed writing to file")
		}
		return nil
	}

	parityDir, ok := s.parityDirs[id.NS]
	if !ok {
		return kerrors.WithMsg(nil, fmt.Sprintf("Unknown namespace: %s", id.NS))
	}

	// do not overwrite existing file if equal
	chunkfpath := chunkPath(id, false)
	if err := s.readIntoWorkingBuf(parityDir, chunkfpath); err != nil {
		return err
	}
	if bytes.Equal(s.workingBuf.Bytes(), in) {
		return nil
	}

	tmpchunkfpath := chunkPath(id, true)
	abschunkfpath, err := kfs.FullFilePath(parityDir, chunkfpath)
	if err != nil {
		return kerrors.WithMsg(err, "Failed computing chunk file abs path")
	}
	abstmpchunkfpath, err := kfs.FullFilePath(parityDir, tmpchunkfpath)
	if err != nil {
		return kerrors.WithMsg(err, "Failed computing tmp chunk file abs path")
	}
	if err := kfs.WriteFile(parityDir, tmpchunkfpath, in, 0o666); err != nil {
		return kerrors.WithMsg(err, "Failed writing tmp chunk file")
	}
	tmpFileExists := true
	defer func() {
		if tmpFileExists {
			if err := kfs.Remove(parityDir, tmpchunkfpath); err != nil {
				retErr = errors.Join(retErr, kerrors.WithMsg(err, "Failed to remove tmp chunk file"))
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

func (s *InPlaceFSStore) Get(ctx context.Context, id chunkstore.ChunkID, out []byte) (retChunkMeta chunkstore.GetChunkMeta, retErr error) {
	ext, err := s.model.GetExtentChunkConfig(ctx, id.NS, id.ExtentID)
	if err != nil {
		return chunkstore.GetChunkMeta{}, kerrors.WithMsg(err, "Failed getting extent")
	}
	if len(out) != int(ext.ChunkSize) {
		return chunkstore.GetChunkMeta{}, kerrors.WithMsg(nil, "Chunk size mismatch with original file extent")
	}
	if id.Idx < uint8(ext.DataChunks) {
		rootDir, ok := s.rootDirs[id.NS]
		if !ok {
			return chunkstore.GetChunkMeta{}, kerrors.WithMsg(nil, fmt.Sprintf("Unknown namespace: %s", id.NS))
		}
		fileExtent, err := s.model.GetFileExtentOffset(ctx, id.NS, id.ExtentID)
		if err != nil {
			return chunkstore.GetChunkMeta{}, kerrors.WithMsg(nil, "Failed getting file extent")
		}
		file, err := s.model.GetFileByID(ctx, id.NS, fileExtent.FileID)
		if err != nil {
			return chunkstore.GetChunkMeta{}, kerrors.WithMsg(nil, "Failed getting file of extent")
		}

		extentOffset := int64(id.Idx) * ext.ChunkSize
		if extentOffset >= ext.Size {
			return chunkstore.GetChunkMeta{}, kerrors.WithMsg(nil, "Chunk seeks past end of extent")
		}
		fileOffset := fileExtent.Offset + extentOffset

		fileReader, err := rootDir.Open(file.Name)
		if err != nil {
			return chunkstore.GetChunkMeta{}, kerrors.WithMsg(err, "Failed opening file")
		}
		defer func() {
			if err := fileReader.Close(); err != nil {
				retErr = errors.Join(retErr, kerrors.WithMsg(err, "Failed closing file"))
			}
		}()
		fileReadSeeker, ok := fileReader.(io.ReadSeeker)
		if !ok {
			return chunkstore.GetChunkMeta{}, kerrors.WithMsg(nil, "FS file is not seekable")
		}
		if _, err := fileReadSeeker.Seek(fileOffset, io.SeekStart); err != nil {
			return chunkstore.GetChunkMeta{}, kerrors.WithMsg(err, "Failed seeking file")
		}
		if nRead, err := io.ReadFull(fileReadSeeker, out); err != nil {
			if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
				return chunkstore.GetChunkMeta{}, kerrors.WithMsg(err, "Failed reading file")
			}
			// zero out remaining bytes as if reading the full original stored chunk
			clear(out[nRead:])
		}
		return chunkstore.GetChunkMeta{
			Size: uint32(len(out)),
		}, nil
	}

	parityDir, ok := s.parityDirs[id.NS]
	if !ok {
		return chunkstore.GetChunkMeta{}, kerrors.WithMsg(nil, fmt.Sprintf("Unknown namespace: %s", id.NS))
	}
	chunkfpath := chunkPath(id, false)
	info, err := fs.Stat(parityDir, chunkfpath)
	if err != nil {
		return chunkstore.GetChunkMeta{}, kerrors.WithMsg(err, "Failed to stat chunk file")
	}
	size := info.Size()
	if size > int64(len(out)) {
		return chunkstore.GetChunkMeta{}, kerrors.WithMsg(nil, "Chunk size exceeds output buffer size")
	}
	f, err := parityDir.Open(chunkfpath)
	if err != nil {
		return chunkstore.GetChunkMeta{}, kerrors.WithMsg(err, "Failed to open chunk file")
	}
	defer func() {
		if err := f.Close(); err != nil {
			retErr = errors.Join(retErr, kerrors.WithMsg(err, "Failed to close chunk file"))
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
	ext, err := s.model.GetExtentChunkConfig(ctx, id.NS, id.ExtentID)
	if err != nil {
		return kerrors.WithMsg(err, "Failed getting extent")
	}
	if id.Idx < uint8(ext.DataChunks) {
		// ignore deleting in-place data chunks
		return nil
	}

	parityDir, ok := s.parityDirs[id.NS]
	if !ok {
		return kerrors.WithMsg(nil, fmt.Sprintf("Unknown namespace: %s", id.NS))
	}
	chunkfpath := chunkPath(id, false)
	tmpchunkfpath := chunkPath(id, true)
	if err := kfs.Remove(parityDir, chunkfpath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return kerrors.WithMsg(err, "Failed to remove chunk file")
	}
	if err := kfs.Remove(parityDir, tmpchunkfpath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return kerrors.WithMsg(err, "Failed to remove chunk file")
	}
	return nil
}

func (s *InPlaceFSStore) DeleteExtent(ctx context.Context, ns string, extentID kuid.UID) error {
	parityDir, ok := s.parityDirs[ns]
	if !ok {
		return kerrors.WithMsg(nil, fmt.Sprintf("Unknown namespace: %s", ns))
	}
	extentdirpath := extentPath(ns, extentID)
	entries, err := fs.ReadDir(parityDir, extentdirpath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return kerrors.WithMsg(err, "Failed to read extent dir")
	}
	for _, i := range entries {
		extentdirentry := path.Join(extentdirpath, i.Name())
		if err := kfs.Remove(parityDir, extentdirentry); err != nil {
			return kerrors.WithMsg(err, "Failed to remove extent dir entry")
		}
	}
	if err := kfs.Remove(parityDir, extentdirpath); err != nil {
		return kerrors.WithMsg(err, "Failed to remove extent dir")
	}
	return nil
}
