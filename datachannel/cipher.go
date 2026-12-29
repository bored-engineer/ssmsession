package datachannel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

// dataKeySize is the size of the KMS data key. The agent encrypts with the
// first half and the client with the second.
const dataKeySize = 64

type sessionCipher struct {
	enc, dec cipher.AEAD
}

func newSessionCipher(key []byte) (*sessionCipher, error) {
	if len(key) != dataKeySize {
		return nil, fmt.Errorf("data key has %d bytes, want %d", len(key), dataKeySize)
	}
	dec, err := newGCM(key[:dataKeySize/2])
	if err != nil {
		return nil, err
	}
	enc, err := newGCM(key[dataKeySize/2:])
	if err != nil {
		return nil, err
	}
	return &sessionCipher{enc: enc, dec: dec}, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// seal returns the nonce followed by the ciphertext.
func (c *sessionCipher) seal(plaintext []byte) []byte {
	nonce := make([]byte, c.enc.NonceSize(), c.enc.NonceSize()+len(plaintext)+c.enc.Overhead())
	_, _ = rand.Read(nonce) // never fails
	return c.enc.Seal(nonce, nonce, plaintext, nil)
}

func (c *sessionCipher) open(b []byte) ([]byte, error) {
	n := c.dec.NonceSize()
	if len(b) < n {
		return nil, errors.New("ciphertext is too short")
	}
	return c.dec.Open(nil, b[:n], b[n:], nil)
}
