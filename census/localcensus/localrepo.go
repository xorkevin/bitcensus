package localcensus

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"

	"xorkevin.dev/bitcensus/dbsql"
	"xorkevin.dev/bitcensus/util/kuid"
	"xorkevin.dev/kerrors"
	"xorkevin.dev/klog"
)

func (s *Service) syncRepo(ctx context.Context, repoName string, flags IngestFlags) (int, int, error) {
	cfg, ok := s.cfg.Repos[repoName]
	if !ok {
		return 0, 0, kerrors.WithMsg(nil, fmt.Sprintf("Invalid repo: %s", repoName))
	}
	rootDir := s.rootDirs[repoName]

	ctx = klog.CtxWithAttrs(ctx,
		klog.AString("repo", repoName),
		klog.AString("reporoot", cfg.Root),
	)
	s.l.Info(ctx, "Syncing repo")

	dirCfgs, err := cfg.getDirConfigs()
	if err != nil {
		return 0, 0, err
	}

	repoFileCount := 0
	repoInvalidFileCount := 0
	for _, i := range dirCfgs {
		if i.match == nil {
			s.l.Debug(ctx, "Adding repo file",
				klog.AString("fpath", i.basePath),
			)
			fileValid, err := s.IngestFile(ctx, repoName, i.basePath, flags)
			if err != nil {
				return repoFileCount, repoInvalidFileCount, kerrors.WithMsg(err, fmt.Sprintf("Failed to sync file: %s", i.basePath))
			}
			repoFileCount++
			if !fileValid {
				repoInvalidFileCount++
			}
		} else {
			s.l.Debug(ctx, "Exploring repo dir",
				klog.AString("dpath", i.basePath),
			)
			info, err := fs.Stat(rootDir, i.basePath)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return repoFileCount, repoInvalidFileCount, kerrors.WithMsg(err, "Failed to stat dir")
			}
			dirFileCount, dirInvalidFileCount, err := s.syncRepoDir(ctx, repoName, i.match, i.basePath, fs.FileInfoToDirEntry(info), flags)
			repoFileCount += dirFileCount
			repoInvalidFileCount += dirInvalidFileCount
			if err != nil {
				return repoFileCount, repoInvalidFileCount, err
			}
		}
	}
	if repoInvalidFileCount == 0 {
		s.l.Info(ctx, "Synced repo",
			klog.AInt("file_count", repoFileCount),
			klog.AInt("invalid_file_count", repoInvalidFileCount),
		)
	} else {
		s.l.Warn(ctx, "Synced repo",
			klog.AInt("file_count", repoFileCount),
			klog.AInt("invalid_file_count", repoInvalidFileCount),
		)
	}
	return repoFileCount, repoInvalidFileCount, nil
}

func (s *Service) syncRepoDir(ctx context.Context, repoName string, match *regexp.Regexp, dpath string, entry fs.DirEntry, flags IngestFlags) (int, int, error) {
	if !entry.IsDir() {
		if !match.MatchString(dpath) {
			s.l.Debug(ctx, "Skipping unmatched file",
				klog.AString("fpath", dpath),
			)
			return 0, 0, nil
		}

		fileValid, err := s.IngestFile(ctx, repoName, dpath, flags)
		if err != nil {
			return 0, 0, kerrors.WithMsg(err, fmt.Sprintf("Failed to sync file: %s", dpath))
		}
		if fileValid {
			return 1, 0, nil
		} else {
			return 1, 1, nil
		}
	}

	s.l.Debug(ctx, "Exploring dir",
		klog.AString("dpath", dpath),
	)

	rootDir := s.rootDirs[repoName]

	entries, err := fs.ReadDir(rootDir, dpath)
	if err != nil {
		return 0, 0, kerrors.WithMsg(err, "Failed reading dir")
	}

	dirFileCount := 0
	dirInvalidFileCount := 0
	for _, i := range entries {
		subdirFileCount, subdirInvalidFileCount, err := s.syncRepoDir(ctx, repoName, match, path.Join(dpath, i.Name()), i, flags)
		dirFileCount += subdirFileCount
		dirInvalidFileCount += subdirInvalidFileCount
		if err != nil {
			return dirFileCount, dirInvalidFileCount, err
		}
	}
	return dirFileCount, dirInvalidFileCount, nil
}

func (s *Service) pruneRepo(ctx context.Context, repoName string, flags IngestFlags) (int, error) {
	cfg, ok := s.cfg.Repos[repoName]
	if !ok {
		return 0, kerrors.WithMsg(nil, fmt.Sprintf("Invalid repo: %s", repoName))
	}
	rootDir := s.rootDirs[repoName]

	ctx = klog.CtxWithAttrs(ctx,
		klog.AString("repo", repoName),
		klog.AString("reporoot", cfg.Root),
	)
	s.l.Info(ctx, "Pruning repo")

	prunedFileCount := 0
	const batchSize = 256
	cursor := ""
	for {
		names, err := s.model.ListFileNames(ctx, repoName, batchSize, cursor)
		if err != nil {
			return prunedFileCount, kerrors.WithMsg(err, "Failed to list file entries")
		}
		if len(names) == 0 {
			break
		}
		for _, i := range names {
			if _, err := fs.Stat(rootDir, i); err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					return prunedFileCount, kerrors.WithMsg(err, "Failed to stat file")
				}
				s.l.Info(ctx, "Deleting file entry", klog.AString("fpath", i))
				if !flags.DryRun {
					if err := s.model.DeleteFile(ctx, repoName, i); err != nil {
						return prunedFileCount, kerrors.WithMsg(err, fmt.Sprintf("Failed deleting file entry %s", i))
					}
					s.l.Info(ctx, "Deleted file entry", klog.AString("fpath", i))
				}
				prunedFileCount++
			}
		}
		if len(names) < batchSize {
			break
		}
		cursor = names[len(names)-1]
	}

	s.l.Info(ctx, "Pruned repo",
		klog.AInt("pruned_file_count", prunedFileCount),
	)
	return prunedFileCount, nil
}

func (s *Service) SyncRepo(ctx context.Context, repoName string, flags IngestFlags) (int, int, int, error) {
	repoFileCount, repoInvalidFileCount, err := s.syncRepo(ctx, repoName, flags)
	if err != nil {
		return repoFileCount, repoInvalidFileCount, 0, err
	}
	if repoInvalidFileCount != 0 {
		return repoFileCount, repoInvalidFileCount, 0, err
	}
	repoPrunedFileCount := 0
	if flags.Prune {
		var err error
		repoPrunedFileCount, err = s.pruneRepo(ctx, repoName, flags)
		if err != nil {
			return repoFileCount, repoInvalidFileCount, 0, err
		}
	}
	return repoFileCount, repoInvalidFileCount, repoPrunedFileCount, nil
}

func (s *Service) SyncRepos(ctx context.Context, flags IngestFlags) (bool, error) {
	shouldPrune := flags.Prune
	flags.Prune = false

	allFileCount := 0
	allInvalidFileCount := 0
	allPrunedFileCount := 0
	repoCount := 0
	invalidRepoCount := 0
	for _, k := range s.repoNames {
		repoFileCount, repoInvalidFileCount, repoPrunedCount, err := s.SyncRepo(ctx, k, flags)
		if err != nil {
			return false, kerrors.WithMsg(err, fmt.Sprintf("Failed syncing repo: %s", k))
		}
		allFileCount += repoFileCount
		allInvalidFileCount += repoInvalidFileCount
		allPrunedFileCount += repoPrunedCount
		repoCount++
		if repoInvalidFileCount != 0 {
			invalidRepoCount++
		}
	}
	if invalidRepoCount != 0 {
		s.l.Warn(ctx, "Synced all repos",
			klog.AInt("file_count", allFileCount),
			klog.AInt("invalid_file_count", allInvalidFileCount),
			klog.AInt("pruned_file_count", allPrunedFileCount),
			klog.AInt("repo_count", repoCount),
			klog.AInt("invalid_repo_count", invalidRepoCount),
		)
		return false, nil
	}

	if shouldPrune {
		s.l.Info(ctx, "Synced ingest all repos",
			klog.AInt("file_count", allFileCount),
			klog.AInt("invalid_file_count", allInvalidFileCount),
			klog.AInt("repo_count", repoCount),
			klog.AInt("invalid_repo_count", invalidRepoCount),
		)
		for _, k := range s.repoNames {
			repoPrunedCount, err := s.pruneRepo(ctx, k, flags)
			if err != nil {
				return false, kerrors.WithMsg(err, fmt.Sprintf("Failed syncing repo: %s", k))
			}
			allPrunedFileCount += repoPrunedCount
		}
	}

	s.l.Info(ctx, "Synced all repos",
		klog.AInt("file_count", allFileCount),
		klog.AInt("invalid_file_count", allInvalidFileCount),
		klog.AInt("pruned_file_count", allPrunedFileCount),
		klog.AInt("repo_count", repoCount),
		klog.AInt("invalid_repo_count", invalidRepoCount),
	)
	return true, nil
}

func (s *Service) VerifyRepo(ctx context.Context, repoName string, flags VerifyFlags) (int, int, int, error) {
	cfg, ok := s.cfg.Repos[repoName]
	if !ok {
		return 0, 0, 0, kerrors.WithMsg(nil, fmt.Sprintf("Invalid repo: %s", repoName))
	}

	ctx = klog.CtxWithAttrs(ctx,
		klog.AString("repo", repoName),
		klog.AString("reporoot", cfg.Root),
	)
	s.l.Info(ctx, "Verifying repo")

	verifiedFileCount := 0
	invalidFileCount := 0
	skippedFileCount := 0
	const batchSize = 256
	cursor := ""
	for {
		names, err := s.model.ListFileNames(ctx, repoName, batchSize, cursor)
		if err != nil {
			return verifiedFileCount, invalidFileCount, skippedFileCount, kerrors.WithMsg(err, "Failed to list db files")
		}
		if len(names) == 0 {
			break
		}
		for _, i := range names {
			fileValid, skipped, err := s.VerifyFile(ctx, repoName, i, flags)
			if err != nil {
				return verifiedFileCount, invalidFileCount, skippedFileCount, kerrors.WithMsg(err, fmt.Sprintf("Failed verifying file: %s", i))
			}
			if fileValid {
				if skipped {
					skippedFileCount++
				} else {
					verifiedFileCount++
				}
			} else {
				invalidFileCount++
			}
		}
		if len(names) < batchSize {
			break
		}
		cursor = names[len(names)-1]
	}

	if invalidFileCount == 0 {
		s.l.Info(ctx, "Verified repo",
			klog.AInt("verified_file_count", verifiedFileCount),
			klog.AInt("invalid_file_count", invalidFileCount),
			klog.AInt("skipped_file_count", skippedFileCount),
		)
	} else {
		s.l.Warn(ctx, "Verified repo",
			klog.AInt("verified_file_count", verifiedFileCount),
			klog.AInt("invalid_file_count", invalidFileCount),
			klog.AInt("skipped_file_count", skippedFileCount),
		)
	}

	return verifiedFileCount, invalidFileCount, skippedFileCount, nil
}

func (s *Service) VerifyRepos(ctx context.Context, flags VerifyFlags) (int, int, error) {
	allVerifiedFileCount := 0
	allInvalidFileCount := 0
	allSkippedFileCount := 0
	repoCount := 0
	invalidRepoCount := 0
	for _, k := range s.repoNames {
		repoVerifiedFileCount, repoInvalidFileCount, repoSkippedFileCount, err := s.VerifyRepo(ctx, k, flags)
		if err != nil {
			return allVerifiedFileCount, allInvalidFileCount, kerrors.WithMsg(err, fmt.Sprintf("Failed verifying repo: %s", k))
		}
		allVerifiedFileCount += repoVerifiedFileCount
		allInvalidFileCount += repoInvalidFileCount
		allSkippedFileCount += repoSkippedFileCount
		repoCount++
		if repoInvalidFileCount != 0 {
			invalidRepoCount++
		}
	}
	if invalidRepoCount == 0 {
		s.l.Info(ctx, "Verified all repos",
			klog.AInt("verified_file_count", allVerifiedFileCount),
			klog.AInt("invalid_file_count", allInvalidFileCount),
			klog.AInt("skipped_file_count", allSkippedFileCount),
			klog.AInt("repo_count", repoCount),
			klog.AInt("invalid_repo_count", invalidRepoCount),
		)
	} else {
		s.l.Warn(ctx, "Verified all repos",
			klog.AInt("verified_file_count", allVerifiedFileCount),
			klog.AInt("invalid_file_count", allInvalidFileCount),
			klog.AInt("skipped_file_count", allSkippedFileCount),
			klog.AInt("repo_count", repoCount),
			klog.AInt("invalid_repo_count", invalidRepoCount),
		)
	}
	return allVerifiedFileCount, allInvalidFileCount, nil
}

func (s *Service) pruneRepoExtents(ctx context.Context, repoName string) (int, int, error) {
	_, ok := s.cfg.Repos[repoName]
	if !ok {
		return 0, 0, kerrors.WithMsg(nil, fmt.Sprintf("Invalid repo: %s", repoName))
	}

	ctx = klog.CtxWithAttrs(ctx,
		klog.AString("repo", repoName),
	)

	s.l.Info(ctx, "Pruning repo extents")

	extentCount := 0
	prunedExtentCount := 0
	const batchSize = 256
	cursor := kuid.UID{}
	for {
		m, err := s.model.ListExtents(ctx, repoName, batchSize, cursor)
		if err != nil {
			return extentCount, prunedExtentCount, kerrors.WithMsg(err, "Failed to list extents")
		}
		if len(m) == 0 {
			break
		}
		for _, i := range m {
			extentCount++
			if i.HasFileExtent {
				continue
			}
			s.l.Debug(ctx, "Deleting extent",
				klog.AString("extent_id", i.ID.Hex()),
			)
			// must delete extent data first for idempotency
			if err := s.store.DeleteExtent(ctx, repoName, i.ID); err != nil {
				return extentCount, prunedExtentCount, kerrors.WithMsg(err, "Failed deleting extent data")
			}
			if err := s.model.DeleteExtent(ctx, repoName, i.ID); err != nil {
				return extentCount, prunedExtentCount, kerrors.WithMsg(err, "Failed deleting extent")
			}
			prunedExtentCount++
			s.l.Debug(ctx, "Deleted extent",
				klog.AString("extent_id", i.ID.Hex()),
			)
		}
		if len(m) < batchSize {
			break
		}
		cursor = m[len(m)-1].ID
	}
	s.l.Info(ctx, "Pruned repo extents",
		klog.AInt("extent_count", extentCount),
		klog.AInt("pruned_extent_count", prunedExtentCount),
	)
	return extentCount, prunedExtentCount, nil
}

func (s *Service) PruneExtents(ctx context.Context) error {
	allExtentCount := 0
	allPrunedExtentCount := 0
	repoCount := 0
	for _, k := range s.repoNames {
		repoExtentCount, repoPrunedExtentCount, err := s.pruneRepoExtents(ctx, k)
		if err != nil {
			return kerrors.WithMsg(err, fmt.Sprintf("Failed pruning repo extents: %s", k))
		}
		allExtentCount += repoExtentCount
		allPrunedExtentCount += repoPrunedExtentCount
		repoCount++
	}
	s.l.Info(ctx, "Pruned all repo extents",
		klog.AInt("extent_count", allExtentCount),
		klog.AInt("pruned_extent_count", allPrunedExtentCount),
		klog.AInt("repo_count", repoCount),
	)
	return nil
}

type (
	// FileEntry is for exporting and importing to and from json
	FileEntry struct {
		Name     string `json:"name"`
		Size     int64  `json:"size"`
		ModTime  int64  `json:"mod_time"`
		Checksum string `json:"checksum"`
	}
)

func (s *Service) ExportRepo(ctx context.Context, repoName string, w io.Writer) error {
	_, ok := s.cfg.Repos[repoName]
	if !ok {
		return kerrors.WithMsg(nil, fmt.Sprintf("Invalid repo: %s", repoName))
	}

	ctx = klog.CtxWithAttrs(ctx,
		klog.AString("repo", repoName),
	)

	s.l.Info(ctx, "Exporting repo")

	fileCount := 0

	j := jsontext.NewEncoder(w)

	cursor := ""
	const batchSize = 256
	for {
		m, err := s.model.ListFiles(ctx, repoName, batchSize, cursor)
		if err != nil {
			return kerrors.WithMsg(err, "Failed to list file entries")
		}
		if len(m) == 0 {
			break
		}
		for _, i := range m {
			if err := json.MarshalEncode(j, FileEntry{
				Name:     i.Name,
				Size:     i.Size,
				ModTime:  i.ModTime,
				Checksum: i.Hash,
			}); err != nil {
				return kerrors.WithMsg(err, "Failed encoding file entry")
			}
			fileCount++
		}
		if len(m) < batchSize {
			break
		}
		cursor = m[len(m)-1].Name
	}

	s.l.Info(ctx, "Exported repo",
		klog.AInt("file_count", fileCount),
	)

	return nil
}

func (s *Service) ImportRepo(ctx context.Context, repoName string, r io.Reader, override bool) error {
	_, ok := s.cfg.Repos[repoName]
	if !ok {
		return kerrors.WithMsg(nil, fmt.Sprintf("Invalid repo: %s", repoName))
	}

	ctx = klog.CtxWithAttrs(ctx,
		klog.AString("repo", repoName),
	)

	s.l.Info(ctx, "Importing into repo")

	fileCount := 0
	importedFileCount := 0
	overridenFileCount := 0

	j := jsontext.NewDecoder(r)

	for {
		var entry FileEntry
		if err := json.UnmarshalDecode(j, &entry); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return kerrors.WithMsg(err, "Malformed file entry")
		}
		if entry.Name == "" {
			return kerrors.WithMsg(nil, "File entry missing name")
		}
		fileCount++
		if m, err := s.model.GetFile(ctx, repoName, entry.Name); err != nil {
			if !errors.Is(err, dbsql.ErrNotFound) {
				return kerrors.WithMsg(err, "Failed getting file entry")
			}
			if _, err = s.model.CreateNewFile(ctx, repoName, entry.Name, entry.Size, entry.ModTime, entry.Checksum); err != nil {
				return kerrors.WithMsg(err, "Failed creating new file entry")
			}
			importedFileCount++
			s.l.Info(ctx, "Imported file",
				klog.AString("fpath", entry.Name),
			)
		} else if entry.Checksum != m.Hash || entry.Size != m.Size {
			if !override {
				if entry.Checksum != m.Hash {
					s.l.Warn(ctx, "Checksum mismatch - skipping update")
				} else {
					s.l.Warn(ctx, "Size mismatch - skipping update")
				}
				continue
			}
			m.Size = entry.Size
			m.ModTime = entry.ModTime
			m.Hash = entry.Checksum
			// discard parity if checksum differs
			m.ExtentCount = -1
			m.LastVerifiedAt = 0
			if err := s.model.DeleteFileExtents(ctx, repoName, m.ID); err != nil {
				return kerrors.WithMsg(err, "Failed deleting file extent models")
			}
			if err := s.model.UpdateFile(ctx, m); err != nil {
				return kerrors.WithMsg(err, "Failed updating file entry")
			}
			overridenFileCount++
			s.l.Info(ctx, "Imported file",
				klog.AString("fpath", entry.Name),
				klog.ABool("override", true),
			)
		}
	}

	s.l.Info(ctx, "Imported into repo",
		klog.AInt("fileCount", fileCount),
		klog.AInt("imported_file_count", importedFileCount),
		klog.AInt("overriden_file_count", overridenFileCount),
	)

	return nil
}
