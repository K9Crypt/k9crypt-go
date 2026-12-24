package compression

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"hash/crc32"
	"io"

	"github.com/K9Crypt/k9crypt-go/src/constants"
)

type ZlibCompressor struct {
	level int
}

func NewZlibCompressor() *ZlibCompressor {
	return &ZlibCompressor{
		level: constants.CompressionLevel,
	}
}

func (z *ZlibCompressor) Compress(data []byte) ([]byte, error) {
	compressed := bytes.NewBuffer(nil)

	deflateWriter, err := zlib.NewWriterLevel(compressed, z.level)
	if err != nil {
		return nil, errors.New("compression error")
	}

	_, err = deflateWriter.Write(data)
	if err != nil {
		deflateWriter.Close()
		return nil, errors.New("compression error")
	}

	err = deflateWriter.Close()
	if err != nil {
		return nil, errors.New("compression error")
	}

	return compressed.Bytes(), nil
}

func (z *ZlibCompressor) Decompress(data []byte) ([]byte, error) {
	return z.DecompressWithLimit(data, constants.MaxDecompressedSize)
}

func (z *ZlibCompressor) DecompressWithLimit(data []byte, limit int) ([]byte, error) {
	if limit < 1 {
		return nil, errors.New("decompression error")
	}

	// never allow a caller to raise the ceiling above the configured hard limit
	budget := limit
	if budget > constants.MaxDecompressedSize {
		budget = constants.MaxDecompressedSize
	}

	if len(data) < 6 {
		return nil, errors.New("decompression error")
	}

	deflateReader, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("decompression error")
	}
	defer deflateReader.Close()

	reader := io.LimitReader(deflateReader, int64(budget)+1)
	decompressed, err := io.ReadAll(reader)
	if err != nil {
		return nil, errors.New("decompression error")
	}

	if len(decompressed) > budget {
		return nil, errors.New("decompression output too large")
	}

	return decompressed, nil
}

func (z *ZlibCompressor) validateInput(data []byte) error {
	if data == nil {
		return errors.New("input data cannot be nil")
	}

	if len(data) == 0 {
		return errors.New("input data cannot be empty")
	}

	if len(data) > constants.MaxPlaintextSize {
		return errors.New("input data too large")
	}

	return nil
}

func (z *ZlibCompressor) CompressWithValidation(data []byte) ([]byte, error) {
	err := z.validateInput(data)
	if err != nil {
		return nil, err
	}

	return z.Compress(data)
}

func (z *ZlibCompressor) DecompressWithValidation(data []byte) ([]byte, error) {
	err := z.validateInput(data)
	if err != nil {
		return nil, err
	}

	return z.Decompress(data)
}

func (z *ZlibCompressor) GetCompressionRatio(original, compressed []byte) float64 {
	if len(original) == 0 {
		return 0.0
	}
	return float64(len(compressed)) / float64(len(original))
}

func (z *ZlibCompressor) CalculateCrc32(data []byte) uint32 {
	return crc32.ChecksumIEEE(data)
}

func (z *ZlibCompressor) SetLevel(level int) error {
	if level < zlib.NoCompression || level > zlib.BestCompression {
		return fmt.Errorf("invalid compression level: must be between %d and %d",
			zlib.NoCompression, zlib.BestCompression)
	}
	z.level = level
	return nil
}

func (z *ZlibCompressor) GetLevel() int {
	return z.level
}
