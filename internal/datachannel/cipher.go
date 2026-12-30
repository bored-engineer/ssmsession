package datachannel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
)

// dataKeySize is the size of the KMS data key. The agent encrypts with the
// first half and the client with the second.
const dataKeySize = 64

type sessionCipher struct {
	enc, dec cipher.AEAD

	mu    sync.Mutex
	nonce [12]byte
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
	c := &sessionCipher{enc: enc, dec: dec}
	_, _ = rand.Read(c.nonce[:]) // never fails
	return c, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// seal returns the nonce followed by the ciphertext. Nonces are generated from
// a randomly initialized 96-bit counter, avoiding the random-nonce birthday
// bound on long sessions (NIST SP 800-38D).
func (c *sessionCipher) seal(plaintext []byte) []byte {
	nonce := make([]byte, len(c.nonce), len(c.nonce)+len(plaintext)+c.enc.Overhead())
	c.mu.Lock()
	copy(nonce, c.nonce[:])
	for i := range c.nonce {
		c.nonce[i]++
		if c.nonce[i] != 0 {
			break
		}
	}
	c.mu.Unlock()
	return c.enc.Seal(nonce, nonce, plaintext, nil)
}

func (c *sessionCipher) open(b []byte) ([]byte, error) {
	n := c.dec.NonceSize()
	if len(b) < n {
		return nil, errors.New("ciphertext is too short")
	}
	return c.dec.Open(nil, b[:n], b[n:], nil)
}
