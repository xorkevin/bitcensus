package localfilemodel

import (
	"context"

	"xorkevin.dev/bitcensus/util/kuid"
	"xorkevin.dev/forge/model/sqldb"
	"xorkevin.dev/kerrors"
)

//go:generate forge model --placeholder-prefix=?

type (
	// Repo is a content tree repository
	Repo interface {
		ListFiles(ctx context.Context, ns string, limit int, afterName string) ([]File, error)
		GetFile(ctx context.Context, ns, name string) (*File, error)
		GetFileByID(ctx context.Context, ns string, id kuid.UID) (*File, error)
		CreateNewFile(ctx context.Context, ns, name string, size int64, modtime int64) (*File, error)
		UpdateFile(ctx context.Context, m *File) error
		DeleteFile(ctx context.Context, ns, name string) error

		CreateNewExtent(ctx context.Context, ns string) (*Extent, error)
		UpdateExtent(ctx context.Context, m *Extent) error

		GetFileExtentByOffset(ctx context.Context, ns string, fileID kuid.UID, logicalOffset int64) (*FileExtent, error)
		GetFileExtentByExtent(ctx context.Context, ns string, extentID kuid.UID) (*FileExtent, error)
		CreateFileExtent(ctx context.Context, ns string, fileID kuid.UID, logicalOffset int64, extentID kuid.UID) error
		DeleteFileExtents(ctx context.Context, ns string, fileID kuid.UID) error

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
		NS             string   `model:"ns,VARCHAR(63)"`
		ID             kuid.UID `model:"id,VARCHAR(63)"`
		Name           string   `model:"name,VARCHAR(4095) NOT NULL"`
		Size           int64    `model:"size,BIGINT NOT NULL"`
		ModTime        int64    `model:"mod_time,BIGINT NOT NULL"`
		Hash           string   `model:"hash,VARCHAR(255) NOT NULL"`
		ExtentCount    int64    `model:"extent_count,BIGINT NOT NULL"`
		LastVerifiedAt int64    `model:"last_verified_at,BIGINT NOT NULL"`
	}

	//forge:model:query file
	fileProps struct {
		Size           int64  `model:"size"`
		ModTime        int64  `model:"mod_time"`
		Hash           string `model:"hash"`
		ExtentCount    int64  `model:"extent_count"`
		LastVerifiedAt int64  `model:"last_verified_at"`
	}

	// Extents is a sequence of chunks
	//forge:model extent
	//forge:model:query extent
	Extent struct {
		NS           string   `model:"ns,VARCHAR(63)"`
		ID           kuid.UID `model:"id,VARCHAR(63)"`
		Size         int64    `model:"size,BIGINT NOT NULL"`
		ChunkSize    int64    `model:"chunk_size,BIGINT NOT NULL"`
		DataChunks   int16    `model:"data_chunks,SMALLINT NOT NULL"`
		ParityChunks int16    `model:"parity_chunks,SMALLINT NOT NULL"`
		Checksums    string   `model:"checksums,VARCHAR NOT NULL"`
	}

	//forge:model:query extent
	extentProps struct {
		Size         int64  `model:"size"`
		ChunkSize    int64  `model:"chunk_size"`
		DataChunks   int16  `model:"data_chunks"`
		ParityChunks int16  `model:"parity_chunks"`
		Checksums    string `model:"checksums"`
	}

	//forge:model fileExtent
	//forge:model:query fileExtent
	fileExtent struct {
		NS       string   `model:"ns,VARCHAR(63)"`
		ExtentID kuid.UID `model:"extent_id,VARCHAR(63)"`
		FileID   kuid.UID `model:"file_id,VARCHAR(63) NOT NULL"`
		Offset   int64    `model:"offset,BIGINT NOT NULL"`
	}

	//forge:model:query fileExtent
	fileExtentExtentIDProps struct {
		ExtentID kuid.UID `model:"extent_id"`
	}

	// FileExtent is an association of an extent with a file
	FileExtent struct {
		NS           string
		ExtentID     kuid.UID
		FileID       kuid.UID
		Offset       int64
		Size         int64
		ChunkSize    int64
		DataChunks   int16
		ParityChunks int16
		Checksums    string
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

func (r *repo) ListFiles(ctx context.Context, ns string, limit int, afterName string) ([]File, error) {
	if afterName == "" {
		m, err := r.fileTable.GetFileAll(ctx, r.db, ns, limit, 0)
		if err != nil {
			return nil, kerrors.WithMsg(err, "Failed getting files")
		}
		return m, nil
	}
	m, err := r.fileTable.GetFileGtName(ctx, r.db, ns, afterName, limit, 0)
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed getting files")
	}
	return m, nil
}

func (r *repo) GetFile(ctx context.Context, ns, name string) (*File, error) {
	m, err := r.fileTable.GetFileByName(ctx, r.db, ns, name)
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed getting file")
	}
	return m, nil
}

func (r *repo) GetFileByID(ctx context.Context, ns string, id kuid.UID) (*File, error) {
	m, err := r.fileTable.GetFileByID(ctx, r.db, ns, id)
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed getting file")
	}
	return m, nil
}

func (r *repo) CreateNewFile(ctx context.Context, ns, name string, size int64, modtime int64) (*File, error) {
	id, err := kuid.New()
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed generating uid")
	}
	m := &File{
		NS:             ns,
		ID:             id,
		Name:           name,
		Size:           size,
		ModTime:        modtime,
		Hash:           "",
		ExtentCount:    -1,
		LastVerifiedAt: 0,
	}
	if err := r.fileTable.Insert(ctx, r.db, m); err != nil {
		return nil, kerrors.WithMsg(err, "Failed inserting file")
	}
	return m, nil
}

func (r *repo) UpdateFile(ctx context.Context, m *File) error {
	if err := r.fileTable.UpdfilePropsByName(ctx, r.db, &fileProps{
		Size:           m.Size,
		ModTime:        m.ModTime,
		Hash:           m.Hash,
		ExtentCount:    m.ExtentCount,
		LastVerifiedAt: m.LastVerifiedAt,
	}, m.NS, m.Name); err != nil {
		return kerrors.WithMsg(err, "Failed updating file")
	}
	return nil
}

func (r *repo) DeleteFile(ctx context.Context, ns, name string) error {
	m, err := r.GetFile(ctx, ns, name)
	if err != nil {
		return err
	}
	if err := r.DeleteFileExtents(ctx, ns, m.ID); err != nil {
		return err
	}
	if err := r.fileTable.DelByName(ctx, r.db, ns, name); err != nil {
		return kerrors.WithMsg(err, "Failed deleting file")
	}
	return nil
}

func (r *repo) CreateNewExtent(ctx context.Context, ns string) (*Extent, error) {
	id, err := kuid.New()
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed generating uid")
	}
	m := &Extent{
		NS:           ns,
		ID:           id,
		Size:         0,
		ChunkSize:    0,
		DataChunks:   0,
		ParityChunks: 0,
		Checksums:    "",
	}
	if err := r.extentTable.Insert(ctx, r.db, m); err != nil {
		return nil, kerrors.WithMsg(err, "Failed inserting extent")
	}
	return m, nil
}

func (r *repo) UpdateExtent(ctx context.Context, m *Extent) error {
	if err := r.extentTable.UpdextentPropsByID(ctx, r.db, &extentProps{
		Size:         m.Size,
		ChunkSize:    m.ChunkSize,
		DataChunks:   m.DataChunks,
		ParityChunks: m.ParityChunks,
		Checksums:    m.Checksums,
	}, m.NS, m.ID); err != nil {
		return kerrors.WithMsg(err, "Failed updating extent")
	}
	return nil
}

func (r *repo) GetFileExtentByOffset(ctx context.Context, ns string, fileID kuid.UID, logicalOffset int64) (*FileExtent, error) {
	m, err := r.fileExtentTable.GetfileExtentExtentIDPropsByOffset(ctx, r.db, ns, fileID, logicalOffset)
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed getting file extent")
	}
	extent, err := r.extentTable.GetExtentByID(ctx, r.db, ns, m.ExtentID)
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed getting extent")
	}
	return &FileExtent{
		NS:           ns,
		ExtentID:     extent.ID,
		FileID:       fileID,
		Offset:       logicalOffset,
		Size:         extent.Size,
		ChunkSize:    extent.ChunkSize,
		DataChunks:   extent.DataChunks,
		ParityChunks: extent.ParityChunks,
		Checksums:    extent.Checksums,
	}, nil
}

func (r *repo) GetFileExtentByExtent(ctx context.Context, ns string, extentID kuid.UID) (*FileExtent, error) {
	fileExtent, err := r.fileExtentTable.GetfileExtentByExtent(ctx, r.db, ns, extentID)
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed getting file extent")
	}
	extent, err := r.extentTable.GetExtentByID(ctx, r.db, ns, extentID)
	if err != nil {
		return nil, kerrors.WithMsg(err, "Failed getting extent")
	}
	return &FileExtent{
		NS:           ns,
		ExtentID:     extentID,
		FileID:       fileExtent.FileID,
		Offset:       fileExtent.Offset,
		Size:         extent.Size,
		ChunkSize:    extent.ChunkSize,
		DataChunks:   extent.DataChunks,
		ParityChunks: extent.ParityChunks,
		Checksums:    extent.Checksums,
	}, nil
}

func (r *repo) CreateFileExtent(ctx context.Context, ns string, fileID kuid.UID, logicalOffset int64, extentID kuid.UID) error {
	if err := r.fileExtentTable.Insert(ctx, r.db, &fileExtent{
		NS:       ns,
		ExtentID: extentID,
		FileID:   fileID,
		Offset:   logicalOffset,
	}); err != nil {
		return kerrors.WithMsg(err, "Failed inserting file extent")
	}
	return nil
}

func (r *repo) DeleteFileExtents(ctx context.Context, ns string, fileID kuid.UID) error {
	if err := r.fileExtentTable.DelByFile(ctx, r.db, ns, fileID); err != nil {
		return kerrors.WithMsg(err, "Failed deleting file extents")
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
