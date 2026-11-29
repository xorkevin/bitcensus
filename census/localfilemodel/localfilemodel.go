package localfilemodel

import (
	"context"
	"time"

	"xorkevin.dev/forge/model/sqldb"
	"xorkevin.dev/kerrors"
)

//go:generate forge model --placeholder-prefix=?

type (
	// Repo is a content tree repository
	Repo interface {
		NewFile(ns, id, name string, size int64, modtime int64, hash string) *File
		ListFiles(ctx context.Context, ns string, limit int, after string) ([]File, error)
		GetFile(ctx context.Context, ns, name string) (*File, error)
		UpdateFile(ctx context.Context, m *File) error
		DeleteFile(ctx context.Context, ns, name string) error
		Setup(ctx context.Context) error
	}

	repo struct {
		db              sqldb.Executor
		fileTable       *fileModelTable
		extentTable     *extentModelTable
		fileExtentTable *fileExtentModelTable
	}

	// File represents a tracked file with metadata
	//forge:model file
	//forge:model:query file
	File struct {
		NS             string `model:"ns,VARCHAR(63)"`
		ID             string `model:"id,VARCHAR(63)"`
		Name           string `model:"name,VARCHAR(4095) NOT NULL"`
		Size           int64  `model:"size,BIGINT NOT NULL"`
		ModTime        int64  `model:"mod_time,BIGINT NOT NULL"`
		Hash           string `model:"hash,VARCHAR(2047) NOT NULL"`
		LastVerifiedAt int64  `model:"last_verified_at,BIGINT NOT NULL"`
	}

	//forge:model:query file
	fileProps struct {
		Size           int64  `model:"size"`
		ModTime        int64  `model:"mod_time"`
		Hash           string `model:"hash"`
		LastVerifiedAt int64  `model:"last_verified_at"`
	}

	// Extents is a sequence of chunks
	//forge:model extent
	//forge:model:query extent
	Extent struct {
		NS           string `model:"ns,VARCHAR(63)"`
		ID           string `model:"id,VARCHAR(63)"`
		Size         int64  `model:"size,BIGINT NOT NULL"`
		ChunkSize    int64  `model:"chunk_size,BIGINT NOT NULL"`
		DataBlocks   int16  `model:"data_blocks,SMALLINT NOT NULL"`
		ParityBlocks int16  `model:"parity_blocks,SMALLINT NOT NULL"`
		Checksums    string `model:"checksums,VARCHAR NOT NULL"`
	}

	//forge:model:query extent
	extentProps struct {
		Size         int64  `model:"size"`
		ChunkSize    int64  `model:"chunk_size"`
		DataBlocks   int16  `model:"data_blocks"`
		ParityBlocks int16  `model:"parity_blocks"`
		Checksums    string `model:"checksums"`
	}

	// FileExtent associates an extent with a file
	//forge:model fileExtent
	//forge:model:query fileExtent
	FileExtent struct {
		NS       string `model:"ns,VARCHAR(63)"`
		FileID   string `model:"file_id,VARCHAR(63)"`
		Idx      int64  `model:"idx,BIGINT"`
		ExtentID string `model:"extent_id,VARCHAR(63) NOT NULL"`
	}

	//forge:model:query fileExtent
	fileExtentProps struct {
		ExtentID string `model:"extent_id"`
	}
)

func New(database sqldb.Executor, fileTable, extentTable, fileExtentTable string) Repo {
	return &repo{
		db: database,
		fileTable: &fileModelTable{
			TableName: fileTable,
		},
		extentTable: &extentModelTable{
			TableName: extentTable,
		},
		fileExtentTable: &fileExtentModelTable{
			TableName: fileExtentTable,
		},
	}
}

func (r *repo) NewFile(ns, id, name string, size int64, modtime int64, hash string) *File {
	return &File{
		NS:             ns,
		ID:             id,
		Name:           name,
		Size:           size,
		ModTime:        modtime,
		Hash:           hash,
		LastVerifiedAt: time.Now().Round(0).UnixMilli(),
	}
}

func (r *repo) fileNameExists(ctx context.Context, d sqldb.Executor, ns, name string) (bool, error) {
	var exists bool
	if err := d.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM "+r.fileTable.TableName+" WHERE ns = $1 AND name = $2);", ns, name).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

func (r *repo) ListFiles(ctx context.Context, ns string, limit int, after string) ([]File, error) {
	if after == "" {
		m, err := r.fileTable.GetFileAll(ctx, r.db, ns, limit, 0)
		if err != nil {
			return nil, kerrors.WithMsg(err, "Failed to get files")
		}
		return m, nil
	}
	m, err := r.fileTable.GetFileGtName(ctx, r.db, ns, after, limit, 0)
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed to get files")
	}
	return m, nil
}

func (r *repo) GetFile(ctx context.Context, ns, name string) (*File, error) {
	m, err := r.fileTable.GetFileByName(ctx, r.db, ns, name)
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed to get file")
	}
	return m, nil
}

func (r *repo) UpdateFile(ctx context.Context, m *File) error {
	exists, err := r.fileNameExists(ctx, r.db, m.NS, m.Name)
	if err != nil {
		return kerrors.WithMsg(err, "Failed to check file existence")
	}
	if exists {
		if err := r.fileTable.UpdfilePropsByName(ctx, r.db, &fileProps{
			Size:           m.Size,
			ModTime:        m.ModTime,
			Hash:           m.Hash,
			LastVerifiedAt: m.LastVerifiedAt,
		}, m.NS, m.Name); err != nil {
			return kerrors.WithMsg(err, "Failed to update file")
		}
		return nil
	}
	if err := r.fileTable.Insert(ctx, r.db, m); err != nil {
		return kerrors.WithMsg(err, "Failed to insert file")
	}
	return nil
}

func (r *repo) DeleteFile(ctx context.Context, ns, name string) error {
	if err := r.fileTable.DelByName(ctx, r.db, ns, name); err != nil {
		return kerrors.WithMsg(err, "Failed to delete file")
	}
	return nil
}

func (r *repo) Setup(ctx context.Context) error {
	if err := r.fileTable.Setup(ctx, r.db); err != nil {
		return kerrors.WithMsg(err, "Failed to setup file table")
	}
	if err := r.extentTable.Setup(ctx, r.db); err != nil {
		return kerrors.WithMsg(err, "Failed to setup extent table")
	}
	if err := r.fileExtentTable.Setup(ctx, r.db); err != nil {
		return kerrors.WithMsg(err, "Failed to setup file extent table")
	}
	return nil
}
