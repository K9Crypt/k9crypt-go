![K9Crypt Go Banner](https://www.upload.ee/image/18577629/k9crypt-go.png)

# K9Crypt Go

Go encryption module. Encrypts strings, bytes, buffered files, and batches with
AES-256-GCM or ChaCha20-Poly1305, a keyed integrity MAC, optional compression,
and optional time-scoped keys.

## Install

```bash
go get github.com/K9Crypt/k9crypt-go
```

## Quick start

```go
package main

import (
	"fmt"
	"log"

	k9crypt "github.com/K9Crypt/k9crypt-go/src"
)

func main() {
	encryptor, err := k9crypt.New("VeryLongSecretKey!@#1234567890")
	if err != nil {
		log.Fatal(err)
	}

	encrypted, err := encryptor.Encrypt("Hello, World!")
	if err != nil {
		log.Fatal(err)
	}

	decrypted, err := encryptor.Decrypt(encrypted)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(decrypted) // Hello, World!
}
```

If no secret key is passed to `NewWithKey(nil)`, the instance generates a random
50-byte key:

```go
encryptor, err := k9crypt.NewGenerated()
if err != nil {
	log.Fatal(err)
}
generatedKey := encryptor.GetGenerated() // byte-slice copy, keep it safe
```

String input is returned as a string; byte input is returned as raw bytes.

## API

### Constructors

- `New(secretKey string) (*K9Crypt, error)`: non-empty string secret.
- `NewGenerated() (*K9Crypt, error)`: random 50-byte secret.
- `NewWithKey(secretKey []byte) (*K9Crypt, error)`: byte-slice secret; `nil`
  generates a key, empty slices are rejected.
- `NewWithOptions`, `NewWithKeyAndOptions`, `NewGeneratedWithOptions`: same
  constructors with an initial compression level.

`CompressionLevel` is `0`-`9`, default `0` (off). Higher means smaller
payloads and more CPU.

### `Encrypt` / `EncryptBytes`

Options:

- `CompressionLevel *int`: override the instance default.
- `TimeStepSeconds uint32`: `1`-`86400`, default `300`.
- `IssuedAtUnix *int64`: Unix timestamp in seconds, default now.
- `CipherId *byte`: AES-256-GCM (`0x00`, default) or ChaCha20-Poly1305 (`0x01`).

### `Decrypt` / `DecryptBytes`

Options:

- `MaxAgeSeconds *int64`: reject payloads older than this.
- `AllowedClockSkewSeconds int64`: clock skew allowance, default `0`.
- `NowUnixSeconds *int64`: override current time (useful in tests).
- `AllowLegacyPayloads *bool`: set `false` to reject V3/V4 payloads.
- `AllowInsecureLegacyPayloads *bool`: set `true` to accept V1/V2 payloads.

### File and batch methods

```go
level := 6
fileCt, err := encryptor.EncryptFile([]byte("buffered data"), &k9crypt.EncryptFileOptions{
	CompressionLevel: level,
	OnProgress: func(p k9crypt.ProgressInfo) {
		fmt.Println(p.ProcessedBytes)
	},
})
filePt, err := encryptor.DecryptFile(fileCt, nil)

manyCt, err := encryptor.EncryptMany([]string{"a", "b", "c"}, &k9crypt.EncryptManyOptions{
	Parallel:  true,
	BatchSize: 2,
})
manyPt, err := encryptor.DecryptMany(manyCt, &k9crypt.DecryptManyOptions{
	Parallel:    true,
	BatchSize:   2,
	SkipInvalid: true,
})
```

- `EncryptFile` / `DecryptFile`: bounded in-memory use, max `16 MiB` input.
- `EncryptMany` / `DecryptMany`: sequential or parallel batches; `BatchSize` is
  clamped to `2`. `SkipInvalid` returns an empty string for failed items instead
  of returning an error.
- `Destroy()`: wipes cached keys and blocks further use of the instance.
- `SetCompressionLevel` / `GetCompressionLevel`: manage the instance default.
- `GetGenerated()`: returns a copy of the generated secret, or `nil` for
  caller-provided secrets.

### Errors

Crypto and payload failures use generic messages such as `encryption failed`,
`decryption failed`, `stream decryption failed`, and `decryption failed`.
They never reveal why a payload was rejected.

Invalid caller options return an `*OptionError` with a specific message and are
not swallowed by generic failures. Match them with `errors.As`.

```go
var optionErr *k9crypt.OptionError
if errors.As(err, &optionErr) {
	fmt.Println(optionErr.Error())
}
```

## Security model

New payloads use **V5**:

- Header: magic, version, flags, cipher, time step, issued time.
- Per-payload random salt and IV.
- Message key derived from the master key + salt + time bucket via HMAC-SHA512.
- Header passed as AEAD associated data.
- Keyed MAC-SHA512 over the authenticated body.
- Freshness checks run only **after** authentication.

Limits: 100 MiB plaintext, 200 MiB ciphertext/base64, 16 MiB files, 100 MiB
decompressed output. These ceilings prevent oversized inputs and decompression
bombs.

`MaxAgeSeconds` is a freshness policy, not a standalone replay-protection
system.

## Legacy payloads

- **V3/V4** (keyed MAC): decrypt by default. Disable with
  `AllowLegacyPayloads: false`.
- **V1/V2** (unkeyed compile-time integrity): disabled unless you pass
  `AllowInsecureLegacyPayloads: true`. Anyone can recompute their digest, so
  enable only for migration.

```go
allowLegacy := false
plaintext, err := encryptor.DecryptWithOptions(ciphertext, &k9crypt.DecryptOptions{
	AllowLegacyPayloads: &allowLegacy,
})

allowInsecure := true
legacyPlaintext, err := encryptor.DecryptWithOptions(legacyCiphertext, &k9crypt.DecryptOptions{
	AllowInsecureLegacyPayloads: &allowInsecure,
})
```

## Agent quick reference

- Entry point: `k9crypt "github.com/K9Crypt/k9crypt-go/src"`.
- Methods: `Encrypt`, `EncryptBytes`, `Decrypt`, `DecryptBytes`, `EncryptFile`,
  `DecryptFile`, `EncryptMany`, `DecryptMany`, `GetGenerated`, `Destroy`.
- Defaults: compression `0`, time step `300`, cipher AES-256-GCM.
- Output: base64 string; original string/byte type is preserved.
- Limits: 100 MiB plaintext, 16 MiB file input, 100 MiB decompressed.
- Security invariants: authenticate before freshness check; generic error
  messages for payload failures; V1/V2 require explicit opt-in.
- Do not log or commit secret keys. Call `Destroy()` when done.

## License

MIT
