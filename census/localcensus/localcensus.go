package localcensus

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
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
	"xorkevin.dev/kerrors"
	"xorkevin.dev/klog"
)

type (
	Service struct {
		l        *klog.LevelLogger
		rootDirs map[string]fs.FS
		codecs   map[string]*extentstore.Codec
		store    chunkstore.Store
		model    localfilemodel.Repo
	}

	IngestFlags struct {
		DryRun bool
	}
)

func NewService(log klog.Logger, rootDirs map[string]fs.FS, codecs map[string]*extentstore.Codec, store chunkstore.Store, model localfilemodel.Repo) *Service {
	return &Service{
		l:        klog.NewLevelLogger(log),
		rootDirs: rootDirs,
		codecs:   codecs,
		store:    store,
		model:    model,
	}
}

const (
	hashPrefix = "$b2b$"
)

func hashBytesToStr(b []byte) string {
	return hashPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func (s *Service) IngestFile(ctx context.Context, ns, fpath string, flags IngestFlags) error {
	rootDir, ok := s.rootDirs[ns]
	if !ok {
		return kerrors.WithMsg(nil, "Invalid namespace")
	}
	info, err := fs.Stat(rootDir, fpath)
	if err != nil {
		return kerrors.WithMsg(err, "Failed to stat file")
	}
	if info.IsDir() {
		return kerrors.WithMsg(nil, "File is dir")
	}

	file, err := s.model.GetFile(ctx, ns, fpath)
	if err != nil {
		if !errors.Is(err, dbsql.ErrNotFound) {
			return kerrors.WithMsg(err, "Failed getting file model")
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

	if !missingHash && !missingExtents && !sizeDiffers && !modTimeDiffers {
		s.l.Debug(ctx, "Skipping unchanged file on matching size and modtime")
		return nil
	}

	s.l.Info(ctx, "Syncing file",
		klog.AString("size", bytefmt.ToString(float64(info.Size()))),
	)
	if flags.DryRun {
		return nil
	}

	if file == nil {
		file, err = s.model.CreateNewFile(ctx, ns, fpath, info.Size(), info.ModTime().UnixNano())
		if err != nil {
			return kerrors.WithMsg(err, "Failed creating new file model")
		}
	}

	if !missingHash && !missingExtents && !sizeDiffers {
		// TODO: trigger verification instead of new ingest
		return nil
	}

	hasher, err := blake2b.New512(nil)
	if err != nil {
		return kerrors.WithMsg(err, "Failed creating hasher")
	}

	fileReader, err := rootDir.Open(fpath)
	if err != nil {
		return kerrors.WithMsg(err, "Failed opening file")
	}
	defer func() {
		if err := fileReader.Close(); err != nil {
			s.l.Err(ctx, kerrors.WithMsg(err, "Failed closing file"))
		}
	}()

	if codec == nil {
		// TODO: impl hash only
	} else {
		// clear any existing file extents before reprocessing
		if err := s.model.DeleteFileExtents(ctx, ns, file.ID); err != nil {
			return kerrors.WithMsg(err, "Failed deleting file extent models")
		}
		if file.ExtentCount >= 0 {
			file.ExtentCount = -1
			if err := s.model.UpdateFile(ctx, file); err != nil {
				return kerrors.WithMsg(err, "Failed updating file model")
			}
		}

		tfileReader := io.TeeReader(fileReader, hasher)
		fileExtentCountAcc := int64(0)
		fileSizeAcc := int64(0)
		logStartTime := time.Now()
		// avoid creating any placeholder extents in the db if there are no bytes
		// to process
		if info.Size() > 0 {
			for {
				ext, err := s.model.CreateNewExtent(ctx, ns)
				if err != nil {
					return kerrors.WithMsg(err, "Failed creating new extent model")
				}
				extmeta, isEOF, err := codec.EncodeAndPut(ctx, ns, ext.ID, tfileReader)
				if err != nil {
					return kerrors.WithMsg(err, "Failed writing file extent")
				}
				if extmeta.LogicalSize == 0 {
					break
				}
				fileSizeAcc += int64(extmeta.LogicalSize)
				ext.Size = int64(extmeta.LogicalSize)
				ext.ChunkSize = int64(extmeta.ChunkSize)
				ext.DataChunks = int16(extmeta.DataChunkCount)
				ext.ParityChunks = int16(extmeta.ParityChunkCount)
				var checksumJsonBuf strings.Builder
				if err := json.MarshalWrite(&checksumJsonBuf, extmeta.Checksums); err != nil {
					return kerrors.WithMsg(err, "Failed to marshal extent checksums")
				}
				ext.Checksums = checksumJsonBuf.String()
				if err := s.model.UpdateExtent(ctx, ext); err != nil {
					return kerrors.WithMsg(err, "Failed updating extent model")
				}
				if err := s.model.CreateFileExtent(ctx, ns, file.ID, fileExtentCountAcc, ext.ID); err != nil {
					return kerrors.WithMsg(err, "Failed creating file extent model")
				}
				fileExtentCountAcc++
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
			klog.AInt64("extents", fileExtentCountAcc),
		)
		if fileSizeAcc != info.Size() {
			s.l.Warn(ctx, "File size changed during encoding",
				klog.AInt64("before", info.Size()),
				klog.AInt64("after", fileSizeAcc),
			)
		}
		file.Size = fileSizeAcc
		file.ModTime = info.ModTime().UnixNano()
		file.ExtentCount = fileExtentCountAcc
	}

	file.Hash = hashBytesToStr(hasher.Sum(nil))
	file.LastVerifiedAt = time.Now().Round(0).UnixNano()
	if err := s.model.UpdateFile(ctx, file); err != nil {
		return kerrors.WithMsg(err, "Failed updating file model")
	}
	return nil
}
