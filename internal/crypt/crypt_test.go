package crypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

const testKeyHex = "4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b"

const knownVector = "MSKOYU48nefM8oZj1e+LCCMJgoWbH5z6f0+OamE/7dU="
const knownPlaintext = "TestPassword123!"

func encryptForTest(t *testing.T, plaintext []byte) string {
	t.Helper()
	key, err := hex.DecodeString(testKeyHex)
	if err != nil {
		t.Fatalf("decode test key: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes init: %v", err)
	}
	pad := block.BlockSize() - len(plaintext)%block.BlockSize()
	padded := make([]byte, 0, len(plaintext)+pad)
	padded = append(padded, plaintext...)
	padded = append(padded, bytes.Repeat([]byte{byte(pad)}, pad)...)
	iv := make([]byte, block.BlockSize())
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	return base64.StdEncoding.EncodeToString(ciphertext)
}

func TestDecryptRoundtripLengths(t *testing.T) {
	cases := []struct {
		name      string
		plaintext string
		wantLen   int
	}{
		{"16bytes", "SixteenByteKeyX!", 16},
		{"32bytes", "ThirtyTwoBytesPlaintextValueAAAA", 32},
		{"33bytes", "ThirtyThreeBytesPlaintextValueAAA", 33},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.plaintext) != tc.wantLen {
				t.Fatalf("fixture %q has length %d, want %d", tc.plaintext, len(tc.plaintext), tc.wantLen)
			}
			got, err := Decrypt(encryptForTest(t, []byte(tc.plaintext)))
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if got != tc.plaintext {
				t.Fatalf("Decrypt = %q, want %q", got, tc.plaintext)
			}
		})
	}
}

func TestDecryptKnownVector(t *testing.T) {
	got, err := Decrypt(knownVector)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if got != knownPlaintext {
		t.Fatalf("Decrypt = %q, want %q", got, knownPlaintext)
	}
}

func TestDecryptRejectsInvalidBase64(t *testing.T) {
	if _, err := Decrypt("not base64 !!"); err == nil {
		t.Fatal("expected error for invalid base64")
	}
}

func TestDecryptRejectsNonBlockSizeLength(t *testing.T) {
	short := base64.StdEncoding.EncodeToString([]byte("12345"))
	if _, err := Decrypt(short); err == nil {
		t.Fatal("expected error for ciphertext not a block multiple")
	}
}

func TestDecryptRejectsBadPadding(t *testing.T) {
	zeroCiphertext := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := Decrypt(zeroCiphertext); err == nil {
		t.Fatal("expected error for missing PKCS7 padding")
	}
}

func TestDecryptRejectsEmptyValue(t *testing.T) {
	if _, err := Decrypt(""); err == nil {
		t.Fatal("expected error for empty cpassword")
	}
}
