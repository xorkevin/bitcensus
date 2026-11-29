package extentstore

import (
	"context"
	"errors"
	"io"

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
		Checksum [16]byte
		IsEmpty  bool
	}

	ExtentMeta struct {
		NS               string
		ID               kuid.UID
		LogicalSize      uint32
		ChunkSize        uint32
		DataChunkCount   uint8
		ParityChunkCount uint8
		Checksums        []ChunkChecksum
	}

	Codec struct {
		l                  *klog.LevelLogger
		spec               CodecSpec
		enc                reedsolomon.Encoder
		store              chunkstore.Store
		workingChunkBuf    []byte
		workingChunks      [][]byte
		workingDataBytes   int
		workingReconstruct [][]byte
		workingValidChunks []bool
		workingLoadAll     bool
	}
)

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
		workingReconstruct: make([][]byte, chunkCount),
		workingValidChunks: make([]bool, chunkCount),
		workingLoadAll:     false,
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

// EncodeAndPut reads up to an extent data capacity bytes from r, encodes data
// and parity chunks, computes XXH128 checksums, and writes chunks to
// [chunkstore.Store].
func (c *Codec) EncodeAndPut(
	ctx context.Context,
	ns string,
	extentID kuid.UID,
	r io.Reader,
) (ExtentMeta, bool, error) {
	nRead, err := io.ReadFull(r, c.workingChunkBuf[:c.workingDataBytes])
	isEOF := errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
	if err != nil && !isEOF {
		return ExtentMeta{}, false, kerrors.WithMsg(err, "Failed reading input file")
	}
	if nRead == 0 {
		return ExtentMeta{}, true, nil
	}

	// zero out remaining bytes so that encoding produces correct parity
	clear(c.workingChunkBuf[nRead:])

	if err := c.enc.Encode(c.workingChunks); err != nil {
		return ExtentMeta{}, false, kerrors.WithMsg(err, "Failed to encode chunks")
	}

	checksums := make([]ChunkChecksum, len(c.workingChunks))
	writtenBytes := 0
	for n, i := range c.workingChunks {
		isData := n < int(c.spec.DataChunkCount)
		isEmpty := isData && writtenBytes >= nRead
		checksums[n] = ChunkChecksum{
			Checksum: [16]byte{},
			IsEmpty:  isEmpty,
		}
		writtenBytes += int(c.spec.ChunkSize)
		if isEmpty {
			continue
		}
		checksums[n].Checksum = chunkstore.HashChunk(i)
		id := chunkstore.ChunkID{
			NS:       ns,
			ExtentID: extentID,
			Idx:      uint8(n),
		}
		meta := chunkstore.PutChunkMeta{
			Size:     c.spec.ChunkSize,
			Checksum: checksums[n].Checksum,
		}
		if err := c.store.Put(ctx, id, meta, i, false); err != nil {
			return ExtentMeta{}, false, kerrors.WithMsg(err, "Failed to store extent chunk")
		}
	}

	return ExtentMeta{
		NS:               ns,
		ID:               extentID,
		LogicalSize:      uint32(nRead),
		ChunkSize:        c.spec.ChunkSize,
		DataChunkCount:   c.spec.DataChunkCount,
		ParityChunkCount: c.spec.ParityChunkCount,
		Checksums:        checksums,
	}, isEOF, nil
}

func (c *Codec) readAndVerifyChunk(
	ctx context.Context,
	id chunkstore.ChunkID,
	expectedSum [16]byte,
	out []byte,
) bool {
	meta, err := c.store.Get(ctx, id, out)
	if err != nil {
		c.l.Err(ctx, kerrors.WithMsg(err, "Failed to read chunk"),
			klog.AString("ns", id.NS),
			klog.AString("extent", id.ExtentID.Base64()),
			klog.AInt("idx", int(id.Idx)),
			klog.ABool("parity", id.Idx >= c.spec.DataChunkCount),
		)
		return false
	}
	defect := ""
	if int(meta.Size) != len(out) {
		defect = "size"
	} else if chunkstore.HashChunk(out) != expectedSum {
		defect = "content"
	}
	if defect != "" {
		c.l.Warn(ctx, "Chunk is corrupted",
			klog.AString("ns", id.NS),
			klog.AString("extent", id.ExtentID.Base64()),
			klog.AInt("idx", int(id.Idx)),
			klog.ABool("parity", id.Idx >= c.spec.DataChunkCount),
			klog.AString("defect", defect),
		)
		return false
	}
	return true
}

func (c *Codec) readExtentIntoBuffer(ctx context.Context, ext ExtentMeta, loadAll bool) (int, error) {
	if ext.ChunkSize != c.spec.ChunkSize {
		return 0, kerrors.WithMsg(nil, "Extent and codec chunk size do not match")
	}
	if ext.DataChunkCount != c.spec.DataChunkCount {
		return 0, kerrors.WithMsg(nil, "Extent and codec data chunk count do not match")
	}
	if ext.ParityChunkCount != c.spec.ParityChunkCount {
		return 0, kerrors.WithMsg(nil, "Extent and codec parity chunk count do not match")
	}

	damagedChunkCount := 0

	c.workingLoadAll = false
	for n, i := range c.workingChunks {
		if !loadAll && n >= int(c.spec.DataChunkCount) && damagedChunkCount == 0 {
			// when not in loading all, not necessary to read parity chunks if no
			// missing data
			break
		}
		if ext.Checksums[n].IsEmpty {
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
		if ok := c.readAndVerifyChunk(ctx, id, ext.Checksums[n].Checksum, i); ok {
			c.workingReconstruct[n] = i
			c.workingValidChunks[n] = true
		} else {
			c.workingReconstruct[n] = i[:0]
			c.workingValidChunks[n] = false
			damagedChunkCount++
		}
		if n == len(c.workingChunks)-1 {
			c.workingLoadAll = true
		}
	}

	return damagedChunkCount, nil
}

func (c *Codec) reconstructExtentInBuffer(ctx context.Context, ext ExtentMeta, damagedChunkCount int, repair bool) error {
	if !c.workingLoadAll {
		return kerrors.WithMsg(nil, "Cannot attempt to reconstruct extent since did not attempt to load all chunks")
	}

	c.l.Warn(ctx, "Reconstructing extent due to damaged chunks",
		klog.AString("ns", ext.NS),
		klog.AString("extent", ext.ID.Base64()),
		klog.AInt("damaged_count", damagedChunkCount),
		klog.AInt("total_count", len(c.workingChunks)),
	)
	if err := c.enc.Reconstruct(c.workingReconstruct); err != nil {
		err := kerrors.WithMsg(err, "Unable to reconstruct extent")
		c.l.Err(ctx, err,
			klog.AString("ns", ext.NS),
			klog.AString("extent", ext.ID.Base64()),
			klog.AInt("damaged_count", damagedChunkCount),
			klog.AInt("total_count", len(c.workingChunks)),
		)
		return err
	}
	if repair {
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
			cksum := chunkstore.HashChunk(i)
			if cksum != ext.Checksums[n].Checksum {
				err := kerrors.WithMsg(nil, "Reconstructed extent checksum differs from original")
				c.l.Err(ctx, err,
					klog.AString("ns", ext.NS),
					klog.AString("extent", ext.ID.Base64()),
					klog.AInt("idx", n),
					klog.ABool("parity", n >= int(c.spec.DataChunkCount)),
				)
				return err
			}
			meta := chunkstore.PutChunkMeta{
				Size:     c.spec.ChunkSize,
				Checksum: cksum,
			}
			if err := c.store.Put(ctx, id, meta, i, true); err != nil {
				return kerrors.WithMsg(err, "Failed to store reconstructed extent chunk")
			}
		}
	}
	return nil
}

func (c *Codec) ReadExtent(ctx context.Context, ext ExtentMeta, out []byte) error {
	if len(out) < int(ext.LogicalSize) {
		return kerrors.WithMsg(nil, "Extent size exceeds output buffer size")
	}

	// for reading, not necessary to read parity chunks if no missing data
	damagedChunkCount, err := c.readExtentIntoBuffer(ctx, ext, false)
	if err != nil {
		return err
	}

	if damagedChunkCount > 0 {
		if err := c.reconstructExtentInBuffer(ctx, ext, damagedChunkCount, false); err != nil {
			return err
		}
	}

	copy(out[:ext.LogicalSize], c.workingChunkBuf)
	return nil
}

func (c *Codec) VerifyExtent(ctx context.Context, ext ExtentMeta, repair bool) error {
	damagedChunkCount, err := c.readExtentIntoBuffer(ctx, ext, true)
	if err != nil {
		return err
	}
	if damagedChunkCount > 0 {
		c.l.Warn(ctx, "Extent has damaged chunks",
			klog.AString("ns", ext.NS),
			klog.AString("extent", ext.ID.Base64()),
			klog.AInt("damaged_count", damagedChunkCount),
			klog.AInt("total_count", len(c.workingChunks)),
		)
		if repair {
			if err := c.reconstructExtentInBuffer(ctx, ext, damagedChunkCount, true); err != nil {
				return err
			}
			c.l.Info(ctx, "Repaired extent chunks",
				klog.AString("ns", ext.NS),
				klog.AString("extent", ext.ID.Base64()),
				klog.AInt("damaged_count", damagedChunkCount),
				klog.AInt("total_count", len(c.workingChunks)),
			)
		}
	} else {
		c.l.Debug(ctx, "Extent chunks verified",
			klog.AString("ns", ext.NS),
			klog.AString("extent", ext.ID.Base64()),
			klog.AInt("total_count", len(c.workingChunks)),
		)
	}
	return nil
}
