package encryption

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"

	"github.com/K9Crypt/k9crypt-go/src/constants"

	"golang.org/x/crypto/chacha20poly1305"
)

type AeadResult struct {
	Ciphertext []byte
	Tag        []byte
}

// EncryptAEAD encrypts data using a single AEAD cipher (AES-256-GCM or ChaCha20-Poly1305)
func EncryptAEAD(data []byte, key []byte, iv []byte, cipherId byte, aad []byte) (*AeadResult, error) {
	if len(key) != constants.KeySize {
		return nil, errors.New("encryption failed")
	}

	aead, err := resolveAead(cipherId, key)
	if err != nil {
		return nil, err
	}

	if len(iv) != aead.NonceSize() {
		return nil, errors.New("encryption failed")
	}

	sealed := aead.Seal(nil, iv, data, aad)
	tagStart := len(sealed) - aead.Overhead()

	ciphertext := make([]byte, tagStart)
	copy(ciphertext, sealed[:tagStart])

	tag := make([]byte, aead.Overhead())
	copy(tag, sealed[tagStart:])

	return &AeadResult{Ciphertext: ciphertext, Tag: tag}, nil
}

// DecryptAEAD decrypts ciphertext using a single AEAD cipher
func DecryptAEAD(ciphertext []byte, key []byte, iv []byte, tag []byte, cipherId byte, aad []byte) ([]byte, error) {
	if len(key) != constants.KeySize {
		return nil, errors.New("decryption failed")
	}

	aead, err := resolveAead(cipherId, key)
	if err != nil {
		return nil, err
	}

	if len(iv) != aead.NonceSize() {
		return nil, errors.New("decryption failed")
	}

	if len(tag) != aead.Overhead() {
		return nil, errors.New("decryption failed")
	}

	sealed := make([]byte, len(ciphertext)+len(tag))
	copy(sealed, ciphertext)
	copy(sealed[len(ciphertext):], tag)

	plaintext, err := aead.Open(nil, iv, sealed, aad)
	if err != nil {
		return nil, errors.New("decryption failed")
	}

	return plaintext, nil
}

// DetectDefaultCipher returns the default cipher ID (AES-256-GCM)
func DetectDefaultCipher() byte {
	return constants.CipherAes256Gcm
}

func resolveAead(cipherId byte, key []byte) (cipher.AEAD, error) {
	if cipherId == constants.CipherAes256Gcm {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, errors.New("encryption failed")
		}

		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, errors.New("encryption failed")
		}

		return aead, nil
	}

	if cipherId == constants.CipherChaCha20Poly1305 {
		aead, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, errors.New("encryption failed")
		}

		return aead, nil
	}

	return nil, errors.New("unsupported cipher ID")
}
