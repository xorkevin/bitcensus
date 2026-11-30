package localcensus

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"golang.org/x/crypto/blake2b"
	"xorkevin.dev/bitcensus/census/localfilemodel"
	"xorkevin.dev/bitcensus/chunkstore"
	"xorkevin.dev/bitcensus/dbsql"
	"xorkevin.dev/bitcensus/extentstore"
	"xorkevin.dev/bitcensus/util/bytefmt"
	"xorkevin.dev/bitcensus/util/kuid"
	"xorkevin.dev/kerrors"
	"xorkevin.dev/klog"
)

type (
	Service struct {
		l          *klog.LevelLogger
		rootDirs   map[string]fs.FS
		codecs     map[string]*extentstore.Codec
		store      chunkstore.Store
		model      localfilemodel.Repo
		workingBuf []byte
	}

	IngestFlags struct {
		DryRun      bool
		Update      bool
		ForceVerify bool
	}

	VerifyFlags struct {
		UpdateParity bool
		Repair       bool
	}
)

func NewService(log klog.Logger, rootDirs map[string]fs.FS, codecs map[string]*extentstore.Codec, store chunkstore.Store, model localfilemodel.Repo) *Service {
	return &Service{
		l:          klog.NewLevelLogger(log),
		rootDirs:   rootDirs,
		codecs:     codecs,
		store:      store,
		model:      model,
		workingBuf: nil,
	}
}

const (
	hashPrefix = "$b2b$"
)

func hashBytesToStr(b []byte) string {
	return hashPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func (s *Service) hashFile(ctx context.Context, f io.Reader, origSize int64) (string, int64, error) {
	hasher, err := blake2b.New512(nil)
	if err != nil {
		return "", 0, kerrors.WithMsg(err, "Failed creating hasher")
	}

	logStartTime := time.Now()
	fileSizeAcc, err := io.Copy(hasher, f)
	if err != nil {
		return "", 0, kerrors.WithMsg(err, "Failed reading file")
	}
	logDuration := time.Since(logStartTime)
	s.l.Info(ctx, "Hashed file",
		klog.AString("size", bytefmt.ToString(float64(fileSizeAcc))),
		klog.ADuration("duration", logDuration),
		klog.AString("datarate", bytefmt.HumanRate(fileSizeAcc, logDuration)),
	)
	if fileSizeAcc != origSize {
		s.l.Warn(ctx, "File size changed during hashing",
			klog.AInt64("before", origSize),
			klog.AInt64("after", fileSizeAcc),
		)
	}
	return hashBytesToStr(hasher.Sum(nil)), fileSizeAcc, nil
}

func (s *Service) encodeFile(ctx context.Context, ns string, fileID kuid.UID, codec *extentstore.Codec, f io.Reader, origSize int64) (string, int64, int64, error) {
	hasher, err := blake2b.New512(nil)
	if err != nil {
		return "", 0, 0, kerrors.WithMsg(err, "Failed creating hasher")
	}
	f = io.TeeReader(f, hasher)

	fileSizeAcc := int64(0)
	extentCountAcc := int64(0)
	logStartTime := time.Now()
	// avoid creating any placeholder extents in the db if there are no bytes
	// to process
	if origSize > 0 {
		for {
			ext, err := s.model.CreateNewExtent(ctx, ns)
			if err != nil {
				return "", fileSizeAcc, extentCountAcc, kerrors.WithMsg(err, "Failed creating new extent model")
			}
			extmeta, isEOF, err := codec.EncodeAndPut(ctx, ns, ext.ID, f)
			if err != nil {
				return "", fileSizeAcc, extentCountAcc, kerrors.WithMsg(err, "Failed writing file extent")
			}
			if extmeta.LogicalSize == 0 {
				break
			}
			ext.Size = int64(extmeta.LogicalSize)
			ext.ChunkSize = int64(extmeta.ChunkSize)
			ext.DataChunks = int16(extmeta.DataChunkCount)
			ext.ParityChunks = int16(extmeta.ParityChunkCount)
			var checksumJsonBuf strings.Builder
			if err := json.MarshalWrite(&checksumJsonBuf, extmeta.Checksums); err != nil {
				return "", fileSizeAcc, extentCountAcc, kerrors.WithMsg(err, "Failed to marshal extent checksums")
			}
			ext.Checksums = checksumJsonBuf.String()
			if err := s.model.UpdateExtent(ctx, ext); err != nil {
				return "", fileSizeAcc, extentCountAcc, kerrors.WithMsg(err, "Failed updating extent model")
			}
			if err := s.model.CreateFileExtent(ctx, ns, fileID, fileSizeAcc, ext.ID); err != nil {
				return "", fileSizeAcc, extentCountAcc, kerrors.WithMsg(err, "Failed creating file extent model")
			}
			fileSizeAcc += int64(extmeta.LogicalSize)
			extentCountAcc++
			if isEOF {
				break
			}
		}
	}
	logDuration := time.Since(logStartTime)
	s.l.Info(ctx, "Encoded file",
		klog.AString("size", bytefmt.ToString(float64(fileSizeAcc))),
		klog.ADuration("duration", logDuration),
		klog.AString("datarate", bytefmt.HumanRate(fileSizeAcc, logDuration)),
		klog.AInt64("extent_count", extentCountAcc),
	)
	if fileSizeAcc != origSize {
		s.l.Warn(ctx, "File size changed during encoding",
			klog.AInt64("before", origSize),
			klog.AInt64("after", fileSizeAcc),
		)
	}
	return hashBytesToStr(hasher.Sum(nil)), fileSizeAcc, extentCountAcc, nil
}

func (s *Service) IngestFile(ctx context.Context, ns, fpath string, flags IngestFlags) (bool, error) {
	rootDir, ok := s.rootDirs[ns]
	if !ok {
		return false, kerrors.WithMsg(nil, fmt.Sprintf("Unknown namespace: %s", ns))
	}
	info, err := fs.Stat(rootDir, fpath)
	if err != nil {
		return false, kerrors.WithMsg(err, "Failed to stat file")
	}
	if info.IsDir() {
		return false, kerrors.WithMsg(nil, "File is dir")
	}

	file, err := s.model.GetFile(ctx, ns, fpath)
	if err != nil {
		if !errors.Is(err, dbsql.ErrNotFound) {
			return false, kerrors.WithMsg(err, "Failed getting file model")
		}
		file = nil
	}

	codec := s.codecs[ns]

	missingHash := true
	missingExtents := codec != nil
	sizeDiffers := true
	modTimeDiffers := true
	if file != nil {
		missingHash = file.Hash == ""
		missingExtents = codec != nil && file.ExtentCount < 0
		sizeDiffers = info.Size() != file.Size
		modTimeDiffers = !info.ModTime().Equal(time.Unix(0, file.ModTime))
	}

	ctx = klog.CtxWithAttrs(ctx,
		klog.AString("ns", ns),
		klog.AString("fpath", fpath),
	)

	if !flags.ForceVerify {
		if !missingHash && !missingExtents && !sizeDiffers && !modTimeDiffers {
			s.l.Debug(ctx, "Skipping unchanged file on matching size and modtime")
			return true, nil
		}
	}

	s.l.Info(ctx, "Syncing file",
		klog.AString("size", bytefmt.ToString(float64(info.Size()))),
	)
	if flags.DryRun {
		return true, nil
	}

	if file == nil {
		file, err = s.model.CreateNewFile(ctx, ns, fpath, info.Size(), info.ModTime().UnixNano())
		if err != nil {
			return false, kerrors.WithMsg(err, "Failed creating new file model")
		}
	}

	if !missingHash {
		if sizeDiffers {
			if !flags.Update {
				s.l.Warn(ctx, "Size mismatch - skipping update")
				return false, nil
			}
			s.l.Warn(ctx, "Size mismatch - updating")
		} else {
			fileValid, skipped, err := s.VerifyFile(ctx, ns, fpath, VerifyFlags{
				UpdateParity: true,
				Repair:       false,
			})
			if err != nil {
				return false, err
			}
			if skipped {
				return false, kerrors.WithMsg(nil, "Skipped verifying file while attempting ingest")
			}
			if fileValid {
				return true, nil
			}
			if !flags.Update {
				s.l.Warn(ctx, "Invalid file - skipping update")
				return false, nil
			}
			s.l.Warn(ctx, "Invalid file - updating")
		}
	}

	fileReader, err := rootDir.Open(fpath)
	if err != nil {
		return false, kerrors.WithMsg(err, "Failed opening file")
	}
	defer func() {
		if err := fileReader.Close(); err != nil {
			s.l.Err(ctx, kerrors.WithMsg(err, "Failed closing file"))
		}
	}()

	if codec == nil {
		// do not modify extents to change the least metadata to accomodate for
		// config changes
		fileHash, fileSizeAcc, err := s.hashFile(ctx, fileReader, info.Size())
		if err != nil {
			return false, err
		}
		file.Size = fileSizeAcc
		file.Hash = fileHash
	} else {
		// clear any existing file extents before reprocessing
		if err := s.model.DeleteFileExtents(ctx, ns, file.ID); err != nil {
			return false, kerrors.WithMsg(err, "Failed deleting file extent models")
		}
		if file.ExtentCount >= 0 {
			file.ExtentCount = -1
			if err := s.model.UpdateFile(ctx, file); err != nil {
				return false, kerrors.WithMsg(err, "Failed updating file model")
			}
		}

		fileHash, fileSizeAcc, extentCountAcc, err := s.encodeFile(ctx, ns, file.ID, codec, fileReader, info.Size())
		if err != nil {
			return false, err
		}
		file.Size = fileSizeAcc
		file.Hash = fileHash
		file.ExtentCount = extentCountAcc
	}

	file.ModTime = info.ModTime().UnixNano()
	file.LastVerifiedAt = time.Now().Round(0).UnixNano()
	if err := s.model.UpdateFile(ctx, file); err != nil {
		return false, kerrors.WithMsg(err, "Failed updating file model")
	}
	return true, nil
}

func (s *Service) ensureWorkingBufSize(targetSize int) {
	if len(s.workingBuf) < targetSize {
		s.workingBuf = make([]byte, targetSize)
	}
}

func (s *Service) verifyFileExtents(ctx context.Context, ns string, fileID kuid.UID, codec *extentstore.Codec, fileSize int64, extentCount int64, repair, repairParity bool) (string, int64, int64, bool, error) {
	hasher, err := blake2b.New512(nil)
	if err != nil {
		return "", 0, 0, false, kerrors.WithMsg(err, "Failed creating hasher")
	}

	fileSizeAcc := int64(0)
	extentCountAcc := int64(0)
	repairedExtents := int64(0)
	invalidExtents := int64(0)
	logStartTime := time.Now()
	for fileSizeAcc < fileSize {
		ext, err := s.model.GetFileExtentByOffset(ctx, ns, fileID, fileSizeAcc)
		if err != nil {
			return "", fileSizeAcc, extentCountAcc, false, kerrors.WithMsg(err, "Failed getting file extent")
		}

		fileSizeAcc += ext.Size
		extentCountAcc++

		extmeta := extentstore.ExtentMeta{
			NS:               ns,
			ID:               ext.ExtentID,
			LogicalSize:      uint32(ext.Size),
			ChunkSize:        uint32(ext.ChunkSize),
			DataChunkCount:   uint8(ext.DataChunks),
			ParityChunkCount: uint8(ext.ParityChunks),
		}
		if err := json.Unmarshal([]byte(ext.Checksums), &extmeta.Checksums); err != nil {
			return "", fileSizeAcc, extentCountAcc, false, kerrors.WithMsg(err, "Failed unmarshaling extent checksums")
		}

		s.ensureWorkingBufSize(int(extmeta.ChunkSize) * (int(extmeta.DataChunkCount) + int(extmeta.ParityChunkCount)))

		extdatabuf := s.workingBuf[:extmeta.LogicalSize]
		extentValid, repairedExtent, err := codec.VerifyExtent(ctx, extmeta, repair, repairParity, extdatabuf)
		if err != nil {
			return "", fileSizeAcc, extentCountAcc, false, kerrors.WithMsg(err, "Failed to verify extent")
		}

		if repairedExtent {
			repairedExtents++
		}
		if !extentValid {
			invalidExtents++
		}

		if _, err := hasher.Write(extdatabuf); err != nil {
			return "", fileSizeAcc, extentCountAcc, false, kerrors.WithMsg(err, "Failed updating file hash")
		}
	}
	logDuration := time.Since(logStartTime)
	if invalidExtents == 0 {
		s.l.Info(ctx, "Verified file extents",
			klog.AString("size", bytefmt.ToString(float64(fileSizeAcc))),
			klog.ADuration("duration", logDuration),
			klog.AString("datarate", bytefmt.HumanRate(fileSizeAcc, logDuration)),
			klog.AInt64("repaired_count", repairedExtents),
			klog.AInt64("total_count", extentCountAcc),
		)
	} else {
		s.l.Warn(ctx, "Found invalid file extents",
			klog.AString("size", bytefmt.ToString(float64(fileSizeAcc))),
			klog.ADuration("duration", logDuration),
			klog.AString("datarate", bytefmt.HumanRate(fileSizeAcc, logDuration)),
			klog.AInt64("invalid_count", invalidExtents),
			klog.AInt64("repaired_count", repairedExtents),
			klog.AInt64("total_count", extentCountAcc),
		)
	}
	if fileSizeAcc != fileSize {
		s.l.Warn(ctx, "File size of extents differs from original",
			klog.AInt64("before", fileSize),
			klog.AInt64("after", fileSizeAcc),
		)
	}
	if extentCountAcc != extentCount {
		s.l.Warn(ctx, "Extent count differs from original",
			klog.AInt64("before", extentCount),
			klog.AInt64("after", extentCountAcc),
		)
	}
	return hashBytesToStr(hasher.Sum(nil)), fileSizeAcc, extentCountAcc, invalidExtents == 0, nil
}

func (s *Service) VerifyFile(ctx context.Context, ns, fpath string, flags VerifyFlags) (bool, bool, error) {
	rootDir, ok := s.rootDirs[ns]
	if !ok {
		return false, false, kerrors.WithMsg(nil, fmt.Sprintf("Unknown namespace: %s", ns))
	}
	info, err := fs.Stat(rootDir, fpath)
	if err != nil {
		return false, false, kerrors.WithMsg(err, "Failed to stat file")
	}
	if info.IsDir() {
		return false, false, kerrors.WithMsg(nil, "File is dir")
	}

	ctx = klog.CtxWithAttrs(ctx,
		klog.AString("ns", ns),
		klog.AString("fpath", fpath),
	)

	file, err := s.model.GetFile(ctx, ns, fpath)
	if err != nil {
		if errors.Is(err, dbsql.ErrNotFound) {
			s.l.Debug(ctx, "Skipping uningested file")
			return false, true, nil
		}
		return false, false, kerrors.WithMsg(err, "Failed getting file model")
	}

	codec := s.codecs[ns]

	// no need to compare modtime for verification; only the content matters
	missingHash := true
	missingExtents := codec != nil
	sizeDiffers := true
	if file != nil {
		missingHash = file.Hash == ""
		missingExtents = codec != nil && file.ExtentCount < 0
		sizeDiffers = info.Size() != file.Size
	}

	if missingHash {
		s.l.Debug(ctx, "Skipping file with no hash")
		return false, true, nil
	}

	s.l.Info(ctx, "Verifying file",
		klog.AString("size", bytefmt.ToString(float64(file.Size))),
	)

	if sizeDiffers {
		s.l.Warn(ctx, "File size differs",
			klog.AInt64("recorded", file.Size),
			klog.AInt64("current", info.Size()),
		)
		return false, false, nil
	}

	if codec == nil || missingExtents {
		if missingExtents {
			s.l.Debug(ctx, "Hashing file due to missing extents")
		}

		fileReader, err := rootDir.Open(fpath)
		if err != nil {
			return false, false, kerrors.WithMsg(err, "Failed opening file")
		}
		defer func() {
			if err := fileReader.Close(); err != nil {
				s.l.Err(ctx, kerrors.WithMsg(err, "Failed closing file"))
			}
		}()

		fileHash, fileSizeAcc, err := s.hashFile(ctx, fileReader, file.Size)
		if err != nil {
			return false, false, err
		}
		if fileSizeAcc != file.Size {
			return false, false, nil
		}
		if fileHash != file.Hash {
			s.l.Warn(ctx, "File hash differs")
			return false, false, nil
		}
	} else {
		fileHash, fileSizeAcc, extentCountAcc, extentsValid, err := s.verifyFileExtents(ctx, ns, file.ID, codec, file.Size, file.ExtentCount, flags.Repair, flags.UpdateParity)
		if err != nil {
			return false, false, err
		}
		if fileSizeAcc != file.Size {
			return false, false, nil
		}
		if fileHash != file.Hash {
			s.l.Warn(ctx, "File hash differs")
			return false, false, nil
		}
		if !extentsValid {
			return false, false, nil
		}
		file.ExtentCount = extentCountAcc
	}

	file.ModTime = info.ModTime().UnixNano()
	file.LastVerifiedAt = time.Now().Round(0).UnixNano()
	if err := s.model.UpdateFile(ctx, file); err != nil {
		return false, false, kerrors.WithMsg(err, "Failed updating file model")
	}
	return true, false, nil
}
