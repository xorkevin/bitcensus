package localcensus

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"
	"xorkevin.dev/kfs"
	"xorkevin.dev/klog"
)

func TestCensus(t *testing.T) {
	t.Parallel()

	assert := require.New(t)

	rootDir := filepath.ToSlash(t.TempDir())

	dataDir := path.Join(rootDir, "bitcensus")
	storageDir := path.Join(rootDir, "storage")

	repoHelloFiles := map[string]string{
		"this/file/is/added.txt": `this file is added`,
	}
	otherFiles := map[string]string{
		"outside/dir/ignored.txt": `this file is ignored`,
		"this/fails/regex.md":     `this file is also ignored`,
	}

	addFile := func(name string, content string) {
		t.Helper()

		name = filepath.FromSlash(path.Join(storageDir, name))
		dir := filepath.Dir(name)
		assert.NoError(os.MkdirAll(dir, 0o777))
		assert.NoError(os.WriteFile(name, []byte(content), 0o666))
	}

	syncFiles := func() {
		t.Helper()

		for k, v := range repoHelloFiles {
			addFile(path.Join("hello", k), v)
		}
		for k, v := range otherFiles {
			addFile(path.Join("hello", k), v)
		}
	}

	syncFiles()

	handler := klog.NewTextSlogHandler(t.Output(), &klog.CommonSlogHandlerOpts{
		Level:           klog.LevelInfo,
		FieldTime:       "",
		FieldTimeLoc:    time.UTC,
		FieldTimeFormat: time.RFC3339Nano,
		FieldSrc:        "",
	}, &klog.SlogHandlerOpts{
		FieldMod: "",
	})
	log := klog.New(klog.OptHandler(handler))

	census, err := NewService(t.Context(), log, Config{
		Repos: map[string]RepoConfig{
			"hello": {
				Root: path.Join(storageDir, "hello"),
				Dirs: []RepoDirConfig{
					{
						Exact: false,
						Path:  "this",
						Match: `.txt$`,
					},
				},
			},
		},
		DataDir: dataDir,
	})
	assert.NoError(err)
	t.Cleanup(func() {
		if err := census.Close(); err != nil {
			t.Error(err)
		}
	})

	checkRepoExport := func(t *testing.T) {
		t.Helper()

		var b bytes.Buffer
		assert.NoError(census.ExportRepo(t.Context(), "hello", &b))
		count := 0
		j := json.NewDecoder(&b)
		for j.More() {
			var entry FileEntry
			assert.NoError(j.Decode(&entry))
			count++
			assert.Contains(repoHelloFiles, entry.Name)
			content := repoHelloFiles[entry.Name]
			assert.Equal(int64(len(content)), entry.Size)
			assert.NotZero(entry.ModTime, entry)
			assert.NotZero(entry.Checksum, entry)
			assert.True(strings.HasPrefix(entry.Checksum, hashPrefix), entry)
		}
		assert.Equal(len(repoHelloFiles), count)
	}

	{
		// sync and check export
		ok, err := census.SyncRepos(t.Context(), IngestFlags{})
		assert.NoError(err)
		assert.True(ok)
		checkRepoExport(t)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)
	}

	{
		// change file and verify should find checksum error
		repoHelloFiles["this/file/is/added.txt"] = `changed file 0`
		syncFiles()

		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(0, verifiedCount)
		assert.Equal(1, invalidCount)
	}

	{
		// a dry run will not modify the db
		ok, err := census.SyncRepos(t.Context(), IngestFlags{
			DryRun: true,
			Update: true,
		})
		assert.NoError(err)
		assert.True(ok)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(0, verifiedCount)
		assert.Equal(1, invalidCount)
	}

	{
		// a sync will not update existing files
		ok, err := census.SyncRepos(t.Context(), IngestFlags{})
		assert.NoError(err)
		assert.False(ok)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(0, verifiedCount)
		assert.Equal(1, invalidCount)
	}

	{
		// an update sync should cause verify to pass again
		ok, err := census.SyncRepos(t.Context(), IngestFlags{
			Update: true,
		})
		assert.NoError(err)
		assert.True(ok)
		checkRepoExport(t)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)
	}

	{
		// a re-sync should not change anything if no changes made
		ok, err := census.SyncRepos(t.Context(), IngestFlags{})
		assert.NoError(err)
		assert.True(ok)
		checkRepoExport(t)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)
	}

	var dbExport bytes.Buffer
	assert.NoError(census.ExportRepo(t.Context(), "hello", &dbExport))

	{
		// simulate a bit flip
		name := filepath.FromSlash(path.Join(storageDir, "hello/this/file/is/added.txt"))
		info, err := os.Stat(name)
		assert.NoError(err)
		repoHelloFiles["this/file/is/added.txt"] = `changed file 1`
		syncFiles()
		assert.NoError(os.Chtimes(name, time.Now(), info.ModTime()))

		// sync will not detect
		ok, err := census.SyncRepos(t.Context(), IngestFlags{})
		assert.NoError(err)
		assert.True(ok)
		checkRepoExport(t)

		// verify should detect
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(0, verifiedCount)
		assert.Equal(1, invalidCount)
	}

	{
		// sync and avoid heuristic check
		ok, err := census.SyncRepos(t.Context(), IngestFlags{
			Update:       true,
			VerifyBefore: time.Now().Round(0).Add(time.Hour),
		})
		assert.NoError(err)
		assert.True(ok)
		checkRepoExport(t)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)
	}

	{
		// import by default does not replace existing files
		dbImport := bytes.NewReader(dbExport.Bytes())
		assert.NoError(census.ImportRepo(t.Context(), "hello", dbImport, false))
		checkRepoExport(t)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)

		dbImport.Reset(dbExport.Bytes())

		assert.NoError(census.ImportRepo(t.Context(), "hello", dbImport, true))
		checkRepoExport(t)
		verifiedCount, invalidCount, err = census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(0, verifiedCount)
		assert.Equal(1, invalidCount)
	}

	{
		// files will only be removed with sync rm after
		name := filepath.FromSlash(path.Join(storageDir, "hello/this/file/is/added.txt"))
		assert.NoError(os.Remove(name))
		delete(repoHelloFiles, "this/file/is/added.txt")

		ok, err := census.SyncRepos(t.Context(), IngestFlags{})
		assert.NoError(err)
		assert.True(ok)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(0, verifiedCount)
		assert.Equal(1, invalidCount)

		ok, err = census.SyncRepos(t.Context(), IngestFlags{
			Prune: true,
		})
		assert.NoError(err)
		assert.True(ok)
		checkRepoExport(t)
		verifiedCount, invalidCount, err = census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(0, verifiedCount)
		assert.Equal(0, invalidCount)
	}

	{
		// import handles file additions
		dbImport := bytes.NewReader(dbExport.Bytes())
		assert.NoError(census.ImportRepo(t.Context(), "hello", dbImport, false))
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(0, verifiedCount)
		assert.Equal(1, invalidCount)
	}
}

func TestParity(t *testing.T) {
	t.Parallel()

	assert := require.New(t)

	rootDir := filepath.ToSlash(t.TempDir())

	dataDir := path.Join(rootDir, "bitcensus")
	storageDir := path.Join(rootDir, "storage")
	parityDir := path.Join(rootDir, "parity")

	repoHelloFiles := map[string]string{
		"file.txt": `this file is added`,
	}

	addFile := func(name string, content string) {
		name = filepath.FromSlash(path.Join(storageDir, name))
		dir := filepath.Dir(name)
		assert.NoError(os.MkdirAll(dir, 0o777))
		assert.NoError(os.WriteFile(name, []byte(content), 0o666))
	}

	syncFiles := func() {
		for k, v := range repoHelloFiles {
			addFile(path.Join("hello", k), v)
		}
	}

	syncFiles()

	handler := klog.NewTextSlogHandler(t.Output(), &klog.CommonSlogHandlerOpts{
		Level:           klog.LevelInfo,
		FieldTime:       "",
		FieldTimeLoc:    time.UTC,
		FieldTimeFormat: time.RFC3339Nano,
		FieldSrc:        "",
	}, &klog.SlogHandlerOpts{
		FieldMod: "",
	})
	log := klog.New(klog.OptHandler(handler))

	census, err := NewService(t.Context(), log, Config{
		Repos: map[string]RepoConfig{
			"hello": {
				Root: path.Join(storageDir, "hello"),
				Dirs: []RepoDirConfig{
					{
						Exact: false,
						Path:  "",
					},
				},
				Parity: ParityConfig{
					Dir:          parityDir,
					ChunkSize:    "128B",
					DataShards:   6,
					ParityShards: 3,
				},
			},
		},
		DataDir: dataDir,
	})
	assert.NoError(err)
	t.Cleanup(func() {
		if err := census.Close(); err != nil {
			t.Error(err)
		}
	})

	checkRepoExport := func(t *testing.T) {
		t.Helper()

		var b bytes.Buffer
		assert.NoError(census.ExportRepo(t.Context(), "hello", &b))
		count := 0
		j := json.NewDecoder(&b)
		for j.More() {
			var entry FileEntry
			assert.NoError(j.Decode(&entry))
			count++
			assert.Contains(repoHelloFiles, entry.Name)
			content := repoHelloFiles[entry.Name]
			assert.Equal(int64(len(content)), entry.Size)
			assert.NotZero(entry.ModTime, entry)
			assert.NotZero(entry.Checksum, entry)
			assert.True(strings.HasPrefix(entry.Checksum, hashPrefix), entry)
		}
		assert.Equal(len(repoHelloFiles), count)
	}

	repoParityDir := kfs.DirFS(filepath.FromSlash(path.Join(parityDir, "hello")))
	var parityExtentDir string

	{
		// sync and check export
		ok, err := census.SyncRepos(t.Context(), IngestFlags{})
		assert.NoError(err)
		assert.True(ok)
		checkRepoExport(t)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)
		// check parity file exists
		extentPaths, err := fs.Glob(repoParityDir, "*/*/*")
		assert.NoError(err)
		assert.Len(extentPaths, 1)
		parityExtentDir = extentPaths[0]
		extentDirEntries, err := fs.ReadDir(repoParityDir, parityExtentDir)
		assert.NoError(err)
		assert.Len(extentDirEntries, 3)
		info, err := fs.Stat(repoParityDir, path.Join(parityExtentDir, "06"))
		assert.NoError(err)

		// additional sync will not change parity file mod time
		ok, err = census.SyncRepos(t.Context(), IngestFlags{
			VerifyBefore: time.Now().Round(0).Add(time.Hour),
		})
		assert.NoError(err)
		assert.True(ok)
		checkRepoExport(t)
		verifiedCount, invalidCount, err = census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)

		info2, err := fs.Stat(repoParityDir, path.Join(parityExtentDir, "06"))
		assert.NoError(err)
		assert.Equal(info.ModTime(), info2.ModTime())
	}

	{
		// check that parity file is repaired on sync
		parityFile, err := fs.ReadFile(repoParityDir, path.Join(parityExtentDir, "06"))
		assert.NoError(err)

		{
			// simulate corrupt parity file
			b := slices.Clone(parityFile)
			b[0] = 0
			b[1] = 0
			b[2] = 0
			b[3] = 0
			assert.NoError(kfs.WriteFile(repoParityDir, path.Join(parityExtentDir, "06"), b, 0o666))
		}

		{
			// parity file change is detected
			verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{
				ReadOnly: true,
			})
			assert.NoError(err)
			assert.Equal(0, verifiedCount)
			assert.Equal(1, invalidCount)

			ok, err := census.SyncRepos(t.Context(), IngestFlags{
				VerifyBefore: time.Now().Round(0).Add(time.Hour),
			})
			assert.NoError(err)
			assert.True(ok)
			checkRepoExport(t)
			verifiedCount, invalidCount, err = census.VerifyRepos(t.Context(), VerifyFlags{})
			assert.NoError(err)
			assert.Equal(1, verifiedCount)
			assert.Equal(0, invalidCount)

			// check that parity file is repaired
			parityFile2, err := fs.ReadFile(repoParityDir, path.Join(parityExtentDir, "06"))
			assert.NoError(err)
			assert.Equal(parityFile, parityFile2)
		}

		{
			// simulate corrupt parity file again
			b := slices.Clone(parityFile)
			b[0] = 0
			b[1] = 0
			b[2] = 0
			b[3] = 0
			assert.NoError(kfs.WriteFile(repoParityDir, path.Join(parityExtentDir, "06"), b, 0o666))
		}

		{
			// verify also repairs parity files
			verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
			assert.NoError(err)
			assert.Equal(1, verifiedCount)
			assert.Equal(0, invalidCount)

			checkRepoExport(t)

			// check that parity file is repaired
			parityFile3, err := fs.ReadFile(repoParityDir, path.Join(parityExtentDir, "06"))
			assert.NoError(err)
			assert.Equal(parityFile, parityFile3)
		}
	}

	{
		// update both hash and parity on file change
		parityFile, err := fs.ReadFile(repoParityDir, path.Join(parityExtentDir, "06"))
		assert.NoError(err)

		repoHelloFiles["file.txt"] = `changed file 0`
		syncFiles()

		ok, err := census.SyncRepos(t.Context(), IngestFlags{})
		assert.NoError(err)
		assert.False(ok)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(0, verifiedCount)
		assert.Equal(1, invalidCount)

		{
			parityFile2, err := fs.ReadFile(repoParityDir, path.Join(parityExtentDir, "06"))
			assert.NoError(err)
			assert.Equal(parityFile, parityFile2)
		}

		ok, err = census.SyncRepos(t.Context(), IngestFlags{
			Update: true,
		})
		assert.NoError(err)
		assert.True(ok)
		checkRepoExport(t)
		verifiedCount, invalidCount, err = census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)

		// Clean up unused extents
		assert.NoError(census.PruneExtents(t.Context()))
		extentPaths, err := fs.Glob(repoParityDir, "*/*/*")
		assert.NoError(err)
		assert.Len(extentPaths, 1)
		parityExtentDir = extentPaths[0]

		{
			parityFile3, err := fs.ReadFile(repoParityDir, path.Join(parityExtentDir, "06"))
			assert.NoError(err)
			assert.NotEqual(parityFile, parityFile3)
		}
	}

	{
		// repair original file
		parityFile, err := fs.ReadFile(repoParityDir, path.Join(parityExtentDir, "06"))
		assert.NoError(err)

		repoHelloFiles["file.txt"] = `changed file 1`
		syncFiles()

		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{
			Repair: true,
		})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)
		verifiedCount, invalidCount, err = census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)

		{
			parityFile2, err := fs.ReadFile(repoParityDir, path.Join(parityExtentDir, "06"))
			assert.NoError(err)
			assert.Equal(parityFile, parityFile2)
		}

		fixedFileBytes, err := os.ReadFile(filepath.FromSlash(path.Join(storageDir, "hello/file.txt")))
		assert.NoError(err)
		assert.Equal([]byte(`changed file 0`), fixedFileBytes)
	}
}

func TestRepair(t *testing.T) {
	t.Parallel()

	assert := require.New(t)

	rootDir := filepath.ToSlash(t.TempDir())

	dataDir := path.Join(rootDir, "bitcensus")
	storageDir := path.Join(rootDir, "storage")
	parityDir := path.Join(rootDir, "parity")

	inpFileName := filepath.FromSlash(path.Join(storageDir, "hello/testfile"))

	const (
		blockSize        uint64 = 64
		fileSize         int64  = 16*int64(blockSize) - 16
		shardCount       uint64 = 8
		parityShardCount uint64 = 4
	)

	var expectedHash [64]byte
	var dataFile [fileSize]byte
	{
		h, err := blake2b.NewXOF(blake2b.OutputLengthUnknown, nil)
		assert.NoError(err)
		_, err = io.ReadFull(h, dataFile[:])
		assert.NoError(err)
		assert.NoError(os.MkdirAll(filepath.FromSlash(path.Join(storageDir, "hello")), 0o777))
		inpFileName := filepath.FromSlash(path.Join(storageDir, "hello/testfile"))
		assert.NoError(os.WriteFile(inpFileName, dataFile[:], 0o666))
		expectedHash = blake2b.Sum512(dataFile[:])
	}

	handler := klog.NewTextSlogHandler(t.Output(), &klog.CommonSlogHandlerOpts{
		Level:           klog.LevelInfo,
		FieldTime:       "",
		FieldTimeLoc:    time.UTC,
		FieldTimeFormat: time.RFC3339Nano,
		FieldSrc:        "",
	}, &klog.SlogHandlerOpts{
		FieldMod: "",
	})
	log := klog.New(klog.OptHandler(handler))

	census, err := NewService(t.Context(), log, Config{
		Repos: map[string]RepoConfig{
			"hello": {
				Root: path.Join(storageDir, "hello"),
				Dirs: []RepoDirConfig{
					{
						Exact: false,
						Path:  "",
					},
				},
				Parity: ParityConfig{
					Dir:          parityDir,
					ChunkSize:    strconv.FormatUint(blockSize, 10) + "B",
					DataShards:   shardCount,
					ParityShards: parityShardCount,
				},
			},
		},
		DataDir: dataDir,
	})
	assert.NoError(err)
	t.Cleanup(func() {
		if err := census.Close(); err != nil {
			t.Error(err)
		}
	})

	repoParityDir := kfs.DirFS(filepath.FromSlash(path.Join(parityDir, "hello")))
	var parityExtentDirs []string

	{
		ok, err := census.SyncRepos(t.Context(), IngestFlags{})
		assert.NoError(err)
		assert.True(ok)
		verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
		assert.NoError(err)
		assert.Equal(1, verifiedCount)
		assert.Equal(0, invalidCount)
		// check parity file exists
		parityExtentDirs, err = fs.Glob(repoParityDir, "*/*/*")
		assert.NoError(err)
		assert.Len(parityExtentDirs, 2)
		modTimes := make(map[string]int64, 2)
		for _, i := range parityExtentDirs {
			info, err := fs.Stat(repoParityDir, i)
			assert.NoError(err)
			modTimes[i] = info.ModTime().UnixNano()
		}
		slices.SortStableFunc(parityExtentDirs, func(a, b string) int {
			return int(modTimes[a]) - int(modTimes[b])
		})
		for _, i := range parityExtentDirs {
			extentDirEntries, err := fs.ReadDir(repoParityDir, i)
			assert.NoError(err)
			assert.Len(extentDirEntries, int(parityShardCount))
			chunkNames := make([]string, parityShardCount)
			for n, j := range extentDirEntries {
				assert.False(j.IsDir())
				chunkNames[n] = j.Name()
			}
			assert.Equal([]string{"08", "09", "0a", "0b"}, chunkNames)
		}
	}

	{
		const damageSize int64 = 128
		const damageIncr int64 = damageSize / 4
		var emptyBytes [damageSize]byte
		injectDamage := func(idx int64) (retErr error) {
			f, err := os.OpenFile(inpFileName, os.O_WRONLY, 0o666)
			if err != nil {
				return err
			}
			defer func() {
				if err := f.Close(); err != nil {
					retErr = errors.Join(retErr, err)
				}
			}()
			if _, err := f.Seek(idx-damageSize, io.SeekStart); err != nil {
				return err
			}
			if _, err := f.Write(emptyBytes[:]); err != nil {
				return err
			}
			return nil
		}

		verifyFile := func() {
			verifiedCount, invalidCount, err := census.VerifyRepos(t.Context(), VerifyFlags{})
			assert.NoError(err)
			assert.Equal(0, verifiedCount)
			assert.Equal(1, invalidCount)
			{
				fixedBytes, err := os.ReadFile(inpFileName)
				assert.NoError(err)
				assert.NotEqual(expectedHash, blake2b.Sum512(fixedBytes))
			}

			verifiedCount, invalidCount, err = census.VerifyRepos(t.Context(), VerifyFlags{
				Repair: true,
			})
			assert.NoError(err)
			assert.Equal(1, verifiedCount)
			assert.Equal(0, invalidCount)
			{
				fixedBytes, err := os.ReadFile(inpFileName)
				assert.NoError(err)
				assert.Equal(expectedHash, blake2b.Sum512(fixedBytes))
			}

			verifiedCount, invalidCount, err = census.VerifyRepos(t.Context(), VerifyFlags{})
			assert.NoError(err)
			assert.Equal(1, verifiedCount)
			assert.Equal(0, invalidCount)
			{
				fixedBytes, err := os.ReadFile(inpFileName)
				assert.NoError(err)
				assert.Equal(expectedHash, blake2b.Sum512(fixedBytes))
			}
		}

		for i := damageSize; i < fileSize+damageIncr*3; i += damageIncr {
			assert.NoError(injectDamage(i))
			verifyFile()
		}

		for i := range 3 {
			assert.NoError(os.Truncate(inpFileName, fileSize-int64(i+1)*damageIncr))
			verifyFile()
		}
	}
}
