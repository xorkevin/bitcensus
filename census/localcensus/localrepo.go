package localcensus

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"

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

	prunedCount := 0
	const batchSize = 32
	cursor := ""
	for {
		m, err := s.model.ListFiles(ctx, repoName, batchSize, cursor)
		if err != nil {
			return prunedCount, kerrors.WithMsg(err, "Failed to list db files")
		}
		if len(m) == 0 {
			break
		}
		for _, i := range m {
			if _, err := fs.Stat(rootDir, i.Name); err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					return prunedCount, kerrors.WithMsg(err, "Failed to stat file")
				}
				s.l.Info(ctx, "Deleting file entry", klog.AString("fpath", i.Name))
				if !flags.DryRun {
					if err := s.model.DeleteFile(ctx, repoName, i.Name); err != nil {
						return prunedCount, kerrors.WithMsg(err, fmt.Sprintf("Failed deleting file entry %s", i.Name))
					}
					s.l.Info(ctx, "Deleted file entry", klog.AString("fpath", i.Name))
				}
				prunedCount++
			}
		}
		if len(m) < batchSize {
			break
		}
		cursor = m[len(m)-1].Name
	}

	s.l.Info(ctx, "Pruned repo",
		klog.AInt("pruned_count", prunedCount),
	)
	return prunedCount, nil
}

func (s *Service) SyncRepo(ctx context.Context, repoName string, flags IngestFlags) (int, int, int, error) {
	repoFileCount, repoInvalidFileCount, err := s.syncRepo(ctx, repoName, flags)
	if err != nil {
		return repoFileCount, repoInvalidFileCount, 0, err
	}
	if repoInvalidFileCount != 0 {
		return repoFileCount, repoInvalidFileCount, 0, err
	}
	repoPrunedCount := 0
	if flags.Prune {
		var err error
		repoPrunedCount, err = s.pruneRepo(ctx, repoName, flags)
		if err != nil {
			return repoFileCount, repoInvalidFileCount, 0, err
		}
	}
	return repoFileCount, repoInvalidFileCount, repoPrunedCount, nil
}

func (s *Service) SyncRepos(ctx context.Context, flags IngestFlags) (bool, error) {
	shouldPrune := flags.Prune
	flags.Prune = false

	allFileCount := 0
	allInvalidFileCount := 0
	allPrunedCount := 0
	repoCount := 0
	invalidRepoCount := 0
	for _, k := range s.repoNames {
		repoFileCount, repoInvalidFileCount, repoPrunedCount, err := s.SyncRepo(ctx, k, flags)
		if err != nil {
			return false, kerrors.WithMsg(err, fmt.Sprintf("Failed syncing repo: %s", k))
		}
		allFileCount += repoFileCount
		allInvalidFileCount += repoInvalidFileCount
		allPrunedCount += repoPrunedCount
		repoCount++
		if repoInvalidFileCount != 0 {
			invalidRepoCount++
		}
	}
	if invalidRepoCount != 0 {
		s.l.Warn(ctx, "Synced all repos",
			klog.AInt("file_count", allFileCount),
			klog.AInt("invalid_file_count", allInvalidFileCount),
			klog.AInt("pruned_count", allPrunedCount),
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
			allPrunedCount += repoPrunedCount
		}
	}

	s.l.Info(ctx, "Synced all repos",
		klog.AInt("file_count", allFileCount),
		klog.AInt("invalid_file_count", allInvalidFileCount),
		klog.AInt("pruned_count", allPrunedCount),
		klog.AInt("repo_count", repoCount),
		klog.AInt("invalid_repo_count", invalidRepoCount),
	)
	return true, nil
}
