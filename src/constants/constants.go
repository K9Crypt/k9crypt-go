package constants

import (
	"encoding/hex"
)

const (
	PayloadCurrentVersion  = 5
	PayloadVersionV1       = 1
	PayloadVersionV2       = 2
	PayloadVersionV3       = 3
	PayloadVersionV4       = 4
	PayloadVersionV5       = 5
	CipherAes256Gcm        = 0x00
	CipherChaCha20Poly1305 = 0x01
	PayloadFlagsNone       = 0
	PayloadFlagBinary      = 1
	PayloadFlagRaw         = 2
	PayloadSupportedFlags  = PayloadFlagBinary | PayloadFlagRaw
	PayloadHeaderSize      = 18
	PayloadHeaderSizeV5    = 19
	DefaultTimeStep        = 300
	MaxTimeStep            = 86400
	GeneratedKeySize       = 50
	SaltSize               = 32
	IvSize                 = 16
	IvSizeV5               = 12
	KeySize                = 32
	TagSize                = 16
	Pbkdf2Iterations       = 600000
	HashSeed               = 0xcafebabe
	Argon2SaltSize         = 16
	Argon2HashLength       = 64
	Argon2Time             = 3
	Argon2Memory           = 64 * 1024
	Argon2Threads          = 4
	CompressionLevel       = 0
	BufferSize             = 4096

	MaxPlaintextSize    = 1024 * 1024 * 100
	MaxBufferedFileSize = 1024 * 1024 * 16
	MaxCiphertextSize   = 1024 * 1024 * 200
	// hard ceiling for decompressed output; bounds decompression-bomb memory use
	MaxDecompressedSize  = 1024 * 1024 * 100
	MinPayloadSize       = SaltSize + 5*IvSize + 1 + TagSize + Argon2SaltSize + Argon2HashLength
	MinV2PayloadSize     = PayloadHeaderSize + MinPayloadSize
	LegacyMinPayloadSize = 1 + 4 + Argon2SaltSize + 4 + Argon2HashLength + 1
	StreamBufferLimit    = 1024 * 1024 * 5

	// v5: header(19) + salt(32) + iv(12) + tag(16) + integritySalt(16) + dataHash(64) = 159
	// the ciphertext may be 0 bytes (empty plaintext), so 159 is the real lower bound
	MinV5PayloadSize = PayloadHeaderSizeV5 + SaltSize + IvSizeV5 + TagSize + Argon2SaltSize + Argon2HashLength
)

var (
	PayloadMagic   = []byte{0x4b, 0x39, 0x43, 0x32}
	TimeKeyContext = []byte("k9crypt:time-key:v1")
	Pepper         []byte
	HmacKey        []byte
	PayloadPepper  []byte
	PayloadHmacKey []byte
)

// master key salt: "k9crypt:v5:master-key-salt:v1"
var MasterKeySalt []byte

// hkdf info prefix: "k9crypt:v5:hkdf:v1"
var HkdfInfoPrefix []byte

func init() {
	var err error

	Pepper, err = hex.DecodeString("766572794c6f6e67416e64436f6d706c657850657070657256616c756531323321402324255e262a28295f2b5b5d7b7d7c3b3a2c2e3c3e3f")
	if err != nil {
		panic(err)
	}

	HmacKey, err = hex.DecodeString("766572794c6f6e67416e64436f6d706c6578484d41434b657956616c756534353621402324255e262a28295f2b5b5d7b7d7c3b3a2c2e3c3e3f")
	if err != nil {
		panic(err)
	}

	PayloadPepper, err = hex.DecodeString("6b39637279707470657070657276616c7565313233214023242526272829")
	if err != nil {
		panic(err)
	}

	PayloadHmacKey, err = hex.DecodeString("6b396372797074686d61636b657976616c7565343536214023242526272829")
	if err != nil {
		panic(err)
	}

	MasterKeySalt, err = hex.DecodeString("6b3963727970743a76353a6d61737465722d6b65792d73616c743a7631")
	if err != nil {
		panic(err)
	}

	HkdfInfoPrefix = []byte("k9crypt:v5:hkdf:v1")
}

type AesMode string

const (
	AesGcm AesMode = "gcm"
	AesCbc AesMode = "cbc"
	AesCfb AesMode = "cfb"
	AesOfb AesMode = "ofb"
	AesCtr AesMode = "ctr"
)

type CompressionType string

const (
	CompressionZlib CompressionType = "zlib"
	CompressionLzma CompressionType = "lzma"
)
