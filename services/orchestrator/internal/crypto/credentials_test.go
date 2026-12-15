package crypto

import (
	"encoding/base64"
	"strings"
	"testing"
)

func testKey() string {
	return base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

func TestRoundTripAndTamperDetection(t *testing.T) {
	c, err := New(testKey())
	if err != nil || c == nil {
		t.Fatalf("new: %v", err)
	}
	sealed, err := c.Encrypt("ghp_secret")
	if err != nil || !IsEncrypted(sealed) || strings.Contains(sealed, "ghp_secret") {
		t.Fatalf("encrypt produced %q (%v)", sealed, err)
	}
	again, _ := c.Encrypt("ghp_secret")
	if again == sealed {
		t.Fatal("nonce reuse: identical ciphertext for identical plaintext")
	}
	plain, err := c.Decrypt(sealed)
	if err != nil || plain != "ghp_secret" {
		t.Fatalf("decrypt = %q, %v", plain, err)
	}
	tampered := sealed[:len(sealed)-4] + "AAAA"
	if _, err := c.Decrypt(tampered); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	other, _ := New(base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210")))
	if _, err := other.Decrypt(sealed); err == nil {
		t.Fatal("ciphertext decrypted with wrong key")
	}
}

func TestLegacyPlaintextAndMissingKey(t *testing.T) {
	var nilCipher *Cipher
	if _, err := nilCipher.Decrypt("legacy-token"); err != ErrPlaintext {
		t.Fatalf("plaintext must never be usable as a credential, got %v", err)
	}
	c, _ := New(testKey())
	if _, err := c.Decrypt("legacy-token"); err != ErrPlaintext {
		t.Fatalf("plaintext must be rejected even with a key, got %v", err)
	}
	if _, err := nilCipher.Encrypt("x"); err != ErrNoKey {
		t.Fatalf("expected ErrNoKey, got %v", err)
	}
	if _, err := New("too-short"); err == nil {
		t.Fatal("short key accepted")
	}
	if c, err := New(""); err != nil || c != nil {
		t.Fatal("empty key should yield nil cipher")
	}
}
