package localcensus

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/blake2b"
	"xorkevin.dev/bitcensus/census/localfilemodel"
	"xorkevin.dev/bitcensus/census/localstore"
	"xorkevin.dev/bitcensus/chunkstore"
	"xorkevin.dev/bitcensus/dbsql"
	"xorkevin.dev/bitcensus/extentstore"
	"xorkevin.dev/bitcensus/util/bytefmt"
	"xorkevin.dev/bitcensus/util/kuid"
	"xorkevin.dev/kerrors"
	"xorkevin.dev/kfs"
	"xorkevin.dev/klog"
)

type (
	Service struct {
		l          *klog.LevelLogger
		cfg        Config
		repoNames  []string
		model      localfilemodel.Repo
		dbCloser   io.Closer
		rootDirs   map[string]fs.FS
		store      chunkstore.Store
		codecs     map[string]*extentstore.Codec
		workingBuf []byte
	}

	Config struct {
		Repos   map[string]RepoConfig `mapstructure:"repos"`
		DataDir string                `mapstructure:"datadir"`
	}

	RepoConfig struct {
		Root   string          `mapstructure:"root"`
		Dirs   []RepoDirConfig `mapstructure:"dirs"`
		Parity ParityConfig    `mapstructure:"parity"`
	}

	RepoDirConfig struct {
		Exact bool   `mapstructure:"exact"`
		Path  string `mapstructure:"path"`
		Match string `mapstructure:"match"`
	}

	repoDirConfig struct {
		basePath string
		match    *regexp.Regexp
	}

	ParityConfig struct {
		Dir          string `mapstructure:"dir"`
		ChunkSize    string `mapstructure:"chunksize"`
		DataShards   uint64 `mapstructure:"datashards"`
		ParityShards uint64 `mapstructure:"parityshards"`
	}

	IngestFlags struct {
		Update       bool
		Prune        bool
		VerifyBefore time.Time
		DryRun       bool
	}

	VerifyFlags struct {
		Before   time.Time
		Repair   bool
		ReadOnly bool
	}
)

func NewService(ctx context.Context, log klog.Logger, cfg Config) (retService *Service, retErr error) {
	s := &Service{
		l:          klog.NewLevelLogger(log),
		cfg:        cfg,
		repoNames:  make([]string, 0, len(cfg.Repos)),
		workingBuf: nil,
	}
	for k := range s.cfg.Repos {
		s.repoNames = append(s.repoNames, k)
	}
	slices.Sort(s.repoNames)
	defer func() {
		if retErr != nil {
			if err := s.Close(); err != nil {
				retErr = errors.Join(retErr, err)
			}
		}
	}()
	if err := s.initLocalFileModel(ctx); err != nil {
		return nil, err
	}
	if err := s.initRepos(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) Close() (retErr error) {
	if s.dbCloser != nil {
		if err := s.dbCloser.Close(); err != nil {
			retErr = errors.Join(retErr, kerrors.WithMsg(err, "Failed closing db"))
		}
		s.dbCloser = nil
	}
	return
}

func (s *Service) initLocalFileModel(ctx context.Context) error {
	// url must be in the form of
	// file:rel/path/to/file.db?optquery=value&otheroptquery=value
	dbDir := path.Join(s.cfg.DataDir, "db")
	u := path.Join(dbDir, "localcensus.db")
	q := url.Values{}
	q.Set("mode", "rwc")
	q.Set("_busy_timeout", "5000")
	q.Set("_journal_mode", "WAL")
	dsn := fmt.Sprintf("file:%s?%s", filepath.FromSlash(u), q.Encode())
	if err := os.MkdirAll(filepath.FromSlash(dbDir), 0o777); err != nil {
		return kerrors.WithMsg(err, "Failed to mkdir for db")
	}
	d := dbsql.NewSQLClient(s.l.Logger.Sublogger("db"), dsn)
	if err := d.Init(); err != nil {
		return kerrors.WithMsg(err, "Failed to init sqlite db client")
	}
	s.model = localfilemodel.New(d, "files", "exts", "fexts")
	s.dbCloser = d
	s.l.Info(ctx, "Using local file model",
		klog.AString("db.engine", "sqlite"),
		klog.AString("db.file", u),
	)
	if err := s.model.Setup(ctx); err != nil {
		return kerrors.WithMsg(err, "Failed setting up local file model")
	}
	return nil
}

func (c ParityConfig) getParityOpts() (extentstore.CodecSpec, error) {
	chunkSize, err := bytefmt.ToBytes(c.ChunkSize)
	if err != nil {
		return extentstore.CodecSpec{}, kerrors.WithMsg(err, "Invalid chunk size")
	}
	if chunkSize == 0 {
		return extentstore.CodecSpec{}, kerrors.WithMsg(nil, "Invalid chunk size")
	}
	if chunkSize > 1<<28 {
		return extentstore.CodecSpec{}, kerrors.WithMsg(nil, "Chunk size must be at most 256 MiB")
	}
	if c.DataShards == 0 {
		return extentstore.CodecSpec{}, kerrors.WithMsg(nil, "Invalid data shards")
	}
	if c.ParityShards == 0 {
		return extentstore.CodecSpec{}, kerrors.WithMsg(nil, "Invalid parity shards")
	}
	if c.DataShards+c.ParityShards > 255 {
		return extentstore.CodecSpec{}, kerrors.WithMsg(nil, "Total chunks must be at most 255")
	}
	return extentstore.CodecSpec{
		ChunkSize:        uint32(chunkSize),
		DataChunkCount:   uint8(c.DataShards),
		ParityChunkCount: uint8(c.ParityShards),
	}, nil
}

func (c RepoDirConfig) getDirConfig() (repoDirConfig, error) {
	p := path.Clean(c.Path)
	if c.Exact {
		return repoDirConfig{
			basePath: p,
			match:    nil,
		}, nil
	}
	r, err := regexp.Compile(c.Match)
	if err != nil {
		return repoDirConfig{}, kerrors.WithMsg(err, fmt.Sprintf("Invalid match regex for dir: %s", p))
	}
	return repoDirConfig{
		basePath: path.Clean(c.Path),
		match:    r,
	}, nil
}

func (c RepoConfig) getDirConfigs() ([]repoDirConfig, error) {
	dirCfgs := make([]repoDirConfig, 0, len(c.Dirs))
	for _, i := range c.Dirs {
		dc, err := i.getDirConfig()
		if err != nil {
			return nil, err
		}
		dirCfgs = append(dirCfgs, dc)
	}
	return dirCfgs, nil
}

func (s *Service) initRepos() error {
	s.rootDirs = make(map[string]fs.FS, len(s.repoNames))
	parityDirs := make(map[string]fs.FS, len(s.repoNames))
	for _, k := range s.repoNames {
		cfg := s.cfg.Repos[k]
		s.rootDirs[k] = kfs.DirFS(cfg.Root)
		if cfg.Parity.Dir != "" {
			parityDirs[k] = kfs.DirFS(cfg.Parity.Dir)
		}
	}
	s.store = localstore.NewInPlaceFSStore(parityDirs, s.rootDirs, s.model)
	s.codecs = make(map[string]*extentstore.Codec)
	codecCache := map[extentstore.CodecSpec]*extentstore.Codec{}
	for _, k := range s.repoNames {
		cfg := s.cfg.Repos[k]
		if cfg.Parity.Dir != "" {
			spec, err := cfg.Parity.getParityOpts()
			if err != nil {
				return err
			}
			codec, ok := codecCache[spec]
			if ok {
				s.codecs[k] = codec
				continue
			}
			codec, err = extentstore.NewCodec(s.l.Logger.Sublogger("extentstore"), spec, s.store)
			if err != nil {
				return kerrors.WithMsg(err, "Failed to create extentstore codec")
			}
			codecCache[spec] = codec
			s.codecs[k] = codec
		}
	}
	return nil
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

	spec := codec.GetSpec()

	fileSizeAcc := int64(0)
	extentCountAcc := int64(0)
	logStartTime := time.Now()
	// avoid creating any placeholder extents in the db if there are no bytes
	// to process
	if origSize > 0 {
		for {
			ext, err := s.model.CreateNewExtent(ctx, ns, int64(spec.ChunkSize), int16(spec.DataChunkCount), int16(spec.ParityChunkCount))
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

func (s *Service) IngestFile(ctx context.Context, ns, fpath string, flags IngestFlags) (retFileValid bool, retErr error) {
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

	if !missingHash && !missingExtents && !sizeDiffers && !modTimeDiffers {
		if flags.VerifyBefore.IsZero() || !time.Unix(0, file.LastVerifiedAt).Before(flags.VerifyBefore) {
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
		file, err = s.model.CreateNewFile(ctx, ns, fpath, info.Size(), info.ModTime().UnixNano(), "")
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
		} else if !missingExtents {
			fileValid, skipped, err := s.VerifyFile(ctx, ns, fpath, VerifyFlags{
				Before:   flags.VerifyBefore,
				Repair:   false,
				ReadOnly: false,
			})
			if err != nil {
				return false, err
			}
			if skipped {
				return false, kerrors.WithMsg(nil, "Skipped verifying file while attempting ingest")
			}
			if fileValid {
				return true, nil
			} else {
				if !flags.Update {
					s.l.Warn(ctx, "Invalid file - skipping update")
					return false, nil
				}
				s.l.Warn(ctx, "Invalid file - updating")
			}
		} else {
			s.l.Warn(ctx, "File missing extents - encoding")
		}
	}

	fileReader, err := rootDir.Open(fpath)
	if err != nil {
		return false, kerrors.WithMsg(err, "Failed opening file")
	}
	defer func() {
		if err := fileReader.Close(); err != nil {
			retErr = errors.Join(retErr, kerrors.WithMsg(err, "Failed closing file"))
		}
	}()

	if codec == nil {
		// do not modify extents to change the least metadata to accomodate for
		// config changes
		fileHash, fileSizeAcc, err := s.hashFile(ctx, fileReader, info.Size())
		if err != nil {
			return false, err
		}
		if !flags.Update {
			if !missingHash && fileHash != file.Hash {
				return false, kerrors.WithMsg(err, "File hash differed on recompute")
			}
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
		if !flags.Update {
			if !missingHash && fileHash != file.Hash {
				return false, kerrors.WithMsg(err, "File hash differed on recompute")
			}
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

func (s *Service) getWorkingBuf(targetSize int) []byte {
	if len(s.workingBuf) < targetSize {
		s.workingBuf = make([]byte, targetSize)
	}
	return s.workingBuf
}

func (s *Service) verifyFileExtents(ctx context.Context, ns string, fileID kuid.UID, codec *extentstore.Codec, fileSize int64, extentCount int64, flags VerifyFlags) (string, int64, int64, bool, error) {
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

		extdatabuf := s.getWorkingBuf(int(extmeta.ChunkSize) * (int(extmeta.DataChunkCount) + int(extmeta.ParityChunkCount)))[:extmeta.LogicalSize]
		extentValid, repairedExtent, err := codec.VerifyExtent(ctx, extmeta, !flags.ReadOnly && flags.Repair, !flags.ReadOnly, extdatabuf)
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

func (s *Service) VerifyFile(ctx context.Context, ns, fpath string, flags VerifyFlags) (retFileValid bool, retSkipped bool, retErr error) {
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

	if !flags.Before.IsZero() && !time.Unix(0, file.LastVerifiedAt).Before(flags.Before) {
		s.l.Debug(ctx, "Skipping recently verified file")
		return true, true, nil
	}

	rootDir, ok := s.rootDirs[ns]
	if !ok {
		return false, false, kerrors.WithMsg(nil, fmt.Sprintf("Unknown namespace: %s", ns))
	}

	info, err := fs.Stat(rootDir, fpath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			s.l.Warn(ctx, "File does not exist")
			return false, false, nil
		}
		return false, false, kerrors.WithMsg(err, "Failed to stat file")
	}
	if info.IsDir() {
		s.l.Warn(ctx, "File path is dir")
		return false, false, nil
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

	if codec == nil || missingExtents {
		if sizeDiffers {
			s.l.Warn(ctx, "File size differs",
				klog.AInt64("recorded", file.Size),
				klog.AInt64("current", info.Size()),
			)
			return false, false, nil
		}

		if missingExtents {
			s.l.Debug(ctx, "Hashing file due to missing extents")
		}

		fileReader, err := rootDir.Open(fpath)
		if err != nil {
			return false, false, kerrors.WithMsg(err, "Failed opening file")
		}
		defer func() {
			if err := fileReader.Close(); err != nil {
				retErr = errors.Join(retErr, kerrors.WithMsg(err, "Failed closing file"))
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
		if sizeDiffers {
			s.l.Warn(ctx, "File size differs",
				klog.AInt64("recorded", file.Size),
				klog.AInt64("current", info.Size()),
			)
			if flags.ReadOnly || !flags.Repair {
				return false, false, nil
			}
		}

		fileHash, fileSizeAcc, extentCountAcc, extentsValid, err := s.verifyFileExtents(ctx, ns, file.ID, codec, file.Size, file.ExtentCount, flags)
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
		if !flags.ReadOnly && flags.Repair {
			if info.Size() > file.Size {
				s.l.Info(ctx, "Truncating original file to target size",
					klog.AInt64("orig_size", info.Size()),
					klog.AInt64("target_size", file.Size),
				)
				fullFilePath, err := kfs.FullFilePath(rootDir, fpath)
				if err != nil {
					return false, false, kerrors.WithMsg(err, "Failed computing file abs path")
				}
				if err := os.Truncate(filepath.FromSlash(fullFilePath), file.Size); err != nil {
					return false, false, kerrors.WithMsg(err, "Failed truncating file")
				}
			}
		}
	}

	file.ModTime = info.ModTime().UnixNano()
	file.LastVerifiedAt = time.Now().Round(0).UnixNano()
	if err := s.model.UpdateFile(ctx, file); err != nil {
		return false, false, kerrors.WithMsg(err, "Failed updating file model")
	}
	return true, false, nil
}
