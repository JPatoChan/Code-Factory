// Package crypto encrypts repository credentials at rest with AES-256-GCM.
//
// Stored values are self-describing: encrypted values carry the "enc:v1:"
// prefix. Anything else is legacy plaintext, which is never used as a
// credential; it must be re-encrypted by the startup migration first.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const prefix = "enc:v1:"

var (
	ErrNoKey      = errors.New("credential encryption key not configured")
	ErrCiphertext = errors.New("invalid credential ciphertext")
	ErrPlaintext  = errors.New("credential is stored in plaintext and must be migrated before use")
)

// Cipher encrypts and decrypts credential strings. A nil *Cipher is valid and
// can still read legacy plaintext values, but refuses to encrypt.
type Cipher struct {
	aead cipher.AEAD
}

// New builds a Cipher from a 32-byte key encoded as base64 or hex. An empty
// key yields a nil Cipher.
func New(encodedKey string) (*Cipher, error) {
	encodedKey = strings.TrimSpace(encodedKey)
	if encodedKey == "" {
		return nil, nil
	}
	key, err := hex.DecodeString(encodedKey)
	if err != nil || len(key) != 32 {
		key, err = base64.StdEncoding.DecodeString(encodedKey)
		if err != nil {
			return nil, fmt.Errorf("credential key must be 32 bytes, hex or base64 encoded")
		}
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("credential key must be exactly 32 bytes (got %d)", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// IsEncrypted reports whether a stored value is in encrypted form.
func IsEncrypted(stored string) bool { return strings.HasPrefix(stored, prefix) }

// Encrypt returns the sealed, prefixed representation of plaintext.
func (c *Cipher) Encrypt(plaintext string) (string, error) {
	if c == nil {
		return "", ErrNoKey
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := c.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return prefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt returns the plaintext for a stored value. Unencrypted values are
// rejected: there is no plaintext fallback.
func (c *Cipher) Decrypt(stored string) (string, error) {
	if !IsEncrypted(stored) {
		return "", ErrPlaintext
	}
	if c == nil {
		return "", ErrNoKey
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, prefix))
	if err != nil || len(raw) < c.aead.NonceSize() {
		return "", ErrCiphertext
	}
	n := c.aead.NonceSize()
	plain, err := c.aead.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return "", ErrCiphertext
	}
	return string(plain), nil
}
