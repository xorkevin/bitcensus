package extentstore

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/zeebo/xxh3"
	"xorkevin.dev/bitcensus/chunkstore"
	"xorkevin.dev/bitcensus/reedsolomon"
	"xorkevin.dev/bitcensus/util/kuid"
	"xorkevin.dev/kerrors"
	"xorkevin.dev/klog"
)

const (
	maxChunkCount uint64 = 255
	maxChunkSize  uint64 = 1 << 28       // 256 MiB
	maxExtentSize uint64 = (1 << 32) - 1 // 4 GiB - 1
)

type (
	CodecSpec struct {
		ChunkSize        uint32
		DataChunkCount   uint8
		ParityChunkCount uint8
	}

	ChunkChecksum struct {
		Sum   [16]byte
		Empty bool
	}

	ExtentChecksums struct {
		Kind string          `json:"kind"`
		Sums []ChunkChecksum `json:"sums"`
	}

	PutExtentMeta struct {
		LogicalSize uint32
		Checksums   ExtentChecksums
	}

	ExtentMeta struct {
		NS               string
		ID               kuid.UID
		LogicalSize      uint32
		ChunkSize        uint32
		DataChunkCount   uint8
		ParityChunkCount uint8
		Checksums        ExtentChecksums
	}

	Codec struct {
		l                  *klog.LevelLogger
		spec               CodecSpec
		enc                reedsolomon.Encoder
		store              chunkstore.Store
		workingChunkBuf    []byte
		workingChunks      [][]byte
		workingDataBytes   int
		workingPutChunks   []chunkstore.PutChunkArgs
		workingReconstruct [][]byte
		workingValidChunks []bool
	}
)

// MarshalText implements [encoding.TextMarshaler]
func (c ChunkChecksum) MarshalText() ([]byte, error) {
	if c.Empty {
		return []byte{}, nil
	}
	return []byte(base64.RawURLEncoding.EncodeToString(c.Sum[:])), nil
}

// UnmarshalText implements [encoding.TextUnmarshaler]
func (c *ChunkChecksum) UnmarshalText(text []byte) error {
	if len(text) == 0 {
		c.Sum = [16]byte{}
		c.Empty = true
		return nil
	}

	b, err := base64.RawURLEncoding.DecodeString(string(text))
	if err != nil {
		return kerrors.WithMsg(err, "Failed to decode b64")
	}
	if len(b) != len(c.Sum) {
		return kerrors.WithMsg(nil, fmt.Sprintf("Did not b64 decode 16 bytes for checksum: %d", len(b)))
	}

	copy(c.Sum[:], b)
	c.Empty = false
	return nil
}

const (
	hashKindXXH128 = "xxh128"
)

func hashChunk(buf []byte) [16]byte {
	return xxh3.Hash128(buf).Bytes()
}

func NewCodec(log klog.Logger, spec CodecSpec, store chunkstore.Store) (*Codec, error) {
	if spec.DataChunkCount < 1 {
		return nil, kerrors.WithMsg(nil, "Must have at least one data chunk")
	}
	if spec.ParityChunkCount < 1 {
		return nil, kerrors.WithMsg(nil, "Must have at least one parity chunk")
	}
	chunkCount := uint64(spec.DataChunkCount) + uint64(spec.ParityChunkCount)
	if chunkCount > maxChunkCount {
		return nil, kerrors.WithMsg(nil, "Total chunks must be at most 255")
	}
	if uint64(spec.ChunkSize) > maxChunkSize {
		return nil, kerrors.WithMsg(nil, "Chunk size must be at most 256 MiB")
	}
	extentSize := uint64(spec.ChunkSize) * chunkCount
	if extentSize > maxExtentSize {
		return nil, kerrors.WithMsg(nil, "Extent size is too large")
	}
	enc, err := reedsolomon.NewVandermondeEncoder(int(spec.DataChunkCount), int(spec.ParityChunkCount))
	if err != nil {
		return nil, err
	}
	chunks, chunkBuf := allocChunkBuffer(int(spec.ChunkSize), int(chunkCount))
	return &Codec{
		l:                  klog.NewLevelLogger(log),
		spec:               spec,
		enc:                enc,
		store:              store,
		workingChunkBuf:    chunkBuf,
		workingChunks:      chunks,
		workingDataBytes:   int(spec.DataChunkCount) * int(spec.ChunkSize),
		workingPutChunks:   make([]chunkstore.PutChunkArgs, chunkCount),
		workingReconstruct: make([][]byte, chunkCount),
		workingValidChunks: make([]bool, chunkCount),
	}, nil
}

func allocChunkBuffer(chunkSize, count int) ([][]byte, []byte) {
	buf := make([]byte, chunkSize*count)
	chunks := make([][]byte, count)
	for i := range chunks {
		start := int(chunkSize) * i
		chunks[i] = buf[start : start+chunkSize : start+chunkSize]
	}
	return chunks, buf
}

func (c *Codec) GetSpec() CodecSpec {
	return c.spec
}

// EncodeAndPut reads up to an extent data capacity bytes from r, encodes data
// and parity chunks, computes XXH128 checksums, and writes chunks to
// [chunkstore.Store].
func (c *Codec) EncodeAndPut(
	ctx context.Context,
	ns string,
	extentID kuid.UID,
	r io.Reader,
) (PutExtentMeta, bool, error) {
	nRead, err := io.ReadFull(r, c.workingChunkBuf[:c.workingDataBytes])
	isEOF := err != nil && (errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF))
	if err != nil && !isEOF {
		return PutExtentMeta{}, false, kerrors.WithMsg(err, "Failed reading input file")
	}
	if nRead == 0 {
		return PutExtentMeta{}, true, nil
	}
	if isEOF {
		// zero out remaining bytes so that encoding produces correct parity
		clear(c.workingChunkBuf[nRead:c.workingDataBytes])
	}

	if err := c.enc.Encode(c.workingChunks); err != nil {
		return PutExtentMeta{}, false, kerrors.WithMsg(err, "Failed encoding chunks")
	}

	checksums := make([]ChunkChecksum, len(c.workingChunks))
	chunks := c.workingPutChunks[:0]
	writtenBytes := 0
	for n, i := range c.workingChunks {
		isData := n < int(c.spec.DataChunkCount)
		isEmpty := isData && writtenBytes >= nRead
		checksums[n] = ChunkChecksum{
			Sum:   [16]byte{},
			Empty: isEmpty,
		}
		writtenBytes += int(c.spec.ChunkSize)
		if isEmpty {
			continue
		}
		checksums[n].Sum = hashChunk(i)
		id := chunkstore.ChunkID{
			NS:       ns,
			ExtentID: extentID,
			Idx:      uint8(n),
		}
		chunks = append(chunks, chunkstore.PutChunkArgs{
			ID:       id,
			Data:     i,
			Size:     c.spec.ChunkSize,
			Checksum: checksums[n].Sum,
			Repair:   false,
		})
	}
	if err := c.store.Put(ctx, chunks); err != nil {
		c.l.Err(ctx, err)
		return PutExtentMeta{}, false, kerrors.WithMsg(err, "Failed storing extent chunks")
	}

	return PutExtentMeta{
		LogicalSize: uint32(nRead),
		Checksums: ExtentChecksums{
			Kind: hashKindXXH128,
			Sums: checksums,
		},
	}, isEOF, nil
}

func (c *Codec) readAndVerifyChunk(
	ctx context.Context,
	id chunkstore.ChunkID,
	expectedSum [16]byte,
	out []byte,
) bool {
	ctx = klog.CtxWithAttrs(ctx,
		klog.AInt("idx", int(id.Idx)),
		klog.ABool("parity", id.Idx >= c.spec.DataChunkCount),
	)
	meta, err := c.store.Get(ctx, id, out)
	if err != nil {
		c.l.Err(ctx, kerrors.WithMsg(err, "Failed to read chunk"))
		return false
	}
	defect := ""
	if int(meta.Size) != len(out) {
		defect = "size"
	} else if hashChunk(out) != expectedSum {
		defect = "content"
	}
	if defect != "" {
		c.l.Warn(ctx, "Chunk is corrupted",
			klog.AString("defect", defect),
		)
		return false
	}
	return true
}

func (c *Codec) readExtentIntoBuffer(ctx context.Context, ext ExtentMeta, loadAll bool) (int, int, bool, error) {
	if ext.ChunkSize != c.spec.ChunkSize {
		return 0, 0, false, kerrors.WithMsg(nil, "Extent and codec chunk size do not match")
	}
	if ext.DataChunkCount != c.spec.DataChunkCount {
		return 0, 0, false, kerrors.WithMsg(nil, "Extent and codec data chunk count do not match")
	}
	if ext.ParityChunkCount != c.spec.ParityChunkCount {
		return 0, 0, false, kerrors.WithMsg(nil, "Extent and codec parity chunk count do not match")
	}
	if ext.Checksums.Kind != hashKindXXH128 {
		return 0, 0, false, kerrors.WithMsg(nil, "Unknown extent checksum alg")
	}

	damagedChunkCount := 0
	damagedDataChunkCount := 0

	loadedAll := false
	for n, i := range c.workingChunks {
		parity := n >= int(c.spec.DataChunkCount)
		if !loadAll && parity && damagedChunkCount == 0 {
			// when not in loading all, not necessary to read parity chunks if no
			// missing data
			break
		}
		if ext.Checksums.Sums[n].Empty {
			// zero out bytes for empty chunk
			clear(i)
			c.workingReconstruct[n] = i
			c.workingValidChunks[n] = true
			continue
		}
		id := chunkstore.ChunkID{
			NS:       ext.NS,
			ExtentID: ext.ID,
			Idx:      uint8(n),
		}
		if ok := c.readAndVerifyChunk(ctx, id, ext.Checksums.Sums[n].Sum, i); ok {
			c.workingReconstruct[n] = i
			c.workingValidChunks[n] = true
		} else {
			c.workingReconstruct[n] = i[:0]
			c.workingValidChunks[n] = false
			damagedChunkCount++
			if !parity {
				damagedDataChunkCount++
			}
		}
		if n == len(c.workingChunks)-1 {
			loadedAll = true
		}
	}

	return damagedChunkCount, damagedDataChunkCount, loadedAll, nil
}

func (c *Codec) reconstructExtentInBuffer(ctx context.Context, damagedChunkCount int) error {
	c.l.Warn(ctx, "Reconstructing extent due to damaged chunks",
		klog.AInt("damaged_count", damagedChunkCount),
		klog.AInt("total_count", len(c.workingChunks)),
	)
	if err := c.enc.Reconstruct(c.workingReconstruct); err != nil {
		err := kerrors.WithMsg(err, "Unable to reconstruct extent")
		c.l.Err(ctx, err,
			klog.AInt("damaged_count", damagedChunkCount),
			klog.AInt("total_count", len(c.workingChunks)),
		)
		return err
	}
	return nil
}

func (c *Codec) repairExtentInBuffer(ctx context.Context, ext ExtentMeta) error {
	chunks := c.workingPutChunks[:0]
	for n, i := range c.workingChunks {
		if c.workingValidChunks[n] {
			// not necessary to repair valid chunks
			continue
		}
		id := chunkstore.ChunkID{
			NS:       ext.NS,
			ExtentID: ext.ID,
			Idx:      uint8(n),
		}
		cksum := hashChunk(i)
		if cksum != ext.Checksums.Sums[n].Sum {
			err := kerrors.WithMsg(nil, "Reconstructed extent checksum differs from original")
			c.l.Err(ctx, err,
				klog.AInt("idx", n),
				klog.ABool("parity", n >= int(c.spec.DataChunkCount)),
			)
			return err
		}
		chunks = append(chunks, chunkstore.PutChunkArgs{
			ID:       id,
			Data:     i,
			Size:     c.spec.ChunkSize,
			Checksum: cksum,
			Repair:   true,
		})
	}
	if len(chunks) > 0 {
		if err := c.store.Put(ctx, chunks); err != nil {
			return kerrors.WithMsg(err, "Failed storing reconstructed extent chunks")
		}
	}
	return nil
}

func (c *Codec) ReadExtent(ctx context.Context, ext ExtentMeta, out []byte) error {
	ctx = klog.CtxWithAttrs(ctx,
		klog.AString("ns", ext.NS),
		klog.AString("extent", ext.ID.Hex()),
	)
	if len(out) < int(ext.LogicalSize) {
		return kerrors.WithMsg(nil, "Extent size exceeds output buffer size")
	}
	// for reading, not necessary to read parity chunks if no missing data
	damagedChunkCount, damagedDataChunkCount, loadedAll, err := c.readExtentIntoBuffer(ctx, ext, false)
	if err != nil {
		return err
	}
	if damagedDataChunkCount > 0 {
		if !loadedAll {
			return kerrors.WithMsg(nil, "Cannot reconstruct extent since did not load all chunks")
		}
		if err := c.reconstructExtentInBuffer(ctx, damagedChunkCount); err != nil {
			return err
		}
	}
	copy(out[:ext.LogicalSize], c.workingChunkBuf)
	return nil
}

func (c *Codec) VerifyExtent(ctx context.Context, ext ExtentMeta, repair, repairParity bool, out []byte) (bool, bool, error) {
	ctx = klog.CtxWithAttrs(ctx,
		klog.AString("ns", ext.NS),
		klog.AString("extent", ext.ID.Hex()),
	)
	if out != nil && len(out) < int(ext.LogicalSize) {
		return false, false, kerrors.WithMsg(nil, "Extent size exceeds output buffer size")
	}
	damagedChunkCount, damagedDataChunkCount, loadedAll, err := c.readExtentIntoBuffer(ctx, ext, true)
	if err != nil {
		return false, false, err
	}
	if damagedChunkCount == 0 {
		c.l.Debug(ctx, "Extent chunks verified",
			klog.AInt("total_count", len(c.workingChunks)),
		)
		if out != nil {
			copy(out[:ext.LogicalSize], c.workingChunkBuf)
		}
		return true, false, nil
	}
	c.l.Warn(ctx, "Extent has damaged chunks",
		klog.AInt("damaged_data_count", damagedDataChunkCount),
		klog.AInt("damaged_count", damagedChunkCount),
		klog.AInt("total_count", len(c.workingChunks)),
	)
	if !repair {
		if damagedDataChunkCount != 0 {
			return false, false, nil
		}
		if !repairParity {
			return false, false, nil
		}
	}
	if !loadedAll {
		return false, false, kerrors.WithMsg(nil, "Cannot reconstruct extent since did not load all chunks")
	}
	if err := c.reconstructExtentInBuffer(ctx, damagedChunkCount); err != nil {
		return false, false, err
	}
	if err := c.repairExtentInBuffer(ctx, ext); err != nil {
		return false, false, err
	}
	c.l.Info(ctx, "Repaired extent chunks",
		klog.AInt("damaged_data_count", damagedDataChunkCount),
		klog.AInt("damaged_count", damagedChunkCount),
		klog.AInt("total_count", len(c.workingChunks)),
	)
	if out != nil {
		copy(out[:ext.LogicalSize], c.workingChunkBuf)
	}
	return true, true, nil
}
