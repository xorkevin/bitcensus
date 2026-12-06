package localcensus

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"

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
	if repoInvalidFileCount != 0 {
		s.l.Warn(ctx, "Synced repo",
			klog.AInt("file_count", repoFileCount),
			klog.AInt("invalid_file_count", repoInvalidFileCount),
		)
	} else {
		s.l.Info(ctx, "Synced repo",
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
			return prunedFileCount, kerrors.WithMsg(err, "Failed to list files entries")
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

func (s *Service) pruneRepoExtents(ctx context.Context, repoName string) (int, int, error) {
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
			// must delete extent data first for idempotency
			if err := s.store.DeleteExtent(ctx, repoName, i.ID); err != nil {
				return extentCount, prunedExtentCount, kerrors.WithMsg(err, "Failed deleting extent data")
			}
			if err := s.model.DeleteExtent(ctx, repoName, i.ID); err != nil {
				return extentCount, prunedExtentCount, kerrors.WithMsg(err, "Failed deleting extent")
			}
			prunedExtentCount++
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
