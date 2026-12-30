package datachannel

import (
	"bytes"
	"sync"
	"testing"
)

func TestSessionCipherRoundTripAndCounterNonces(t *testing.T) {
	var key [dataKeySize]byte
	for i := range key {
		key[i] = byte(i)
	}
	client, err := newSessionCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	// Agent encrypts with first half and decrypts with second half (opposite of client).
	var swapped [dataKeySize]byte
	copy(swapped[:32], key[32:])
	copy(swapped[32:], key[:32])
	agent, err := newSessionCipher(swapped[:])
	if err != nil {
		t.Fatal(err)
	}

	// Verify carry propagation across byte boundaries and full wrap-around.
	client.nonce = [12]byte{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	wantNonces := [][12]byte{
		{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	}
	for i, want := range wantNonces {
		ct := client.seal([]byte("hello"))
		if !bytes.Equal(ct[:12], want[:]) {
			t.Fatalf("frame %d nonce = %x, want %x", i, ct[:12], want)
		}
		pt, err := agent.open(ct)
		if err != nil || string(pt) != "hello" {
			t.Fatalf("frame %d open = %q, %v", i, pt, err)
		}
	}
}

func TestSessionCipherConcurrentUniqueNonces(t *testing.T) {
	var key [dataKeySize]byte
	c, err := newSessionCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	const goroutines, perG = 8, 64
	results := make(chan [12]byte, goroutines*perG)
	var wg sync.WaitGroup
	for range goroutines {
		wg.Go(func() {
			for range perG {
				ct := c.seal([]byte("x"))
				var n [12]byte
				copy(n[:], ct[:12])
				results <- n
			}
		})
	}
	wg.Wait()
	close(results)
	seen := make(map[[12]byte]struct{}, goroutines*perG)
	for n := range results {
		if _, dup := seen[n]; dup {
			t.Fatalf("duplicate nonce %x", n)
		}
		seen[n] = struct{}{}
	}
}

func TestSessionCipherErrors(t *testing.T) {
	if _, err := newSessionCipher(make([]byte, 32)); err == nil {
		t.Fatal("expected error for short key")
	}
	c, err := newSessionCipher(make([]byte, dataKeySize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.open([]byte("short")); err == nil {
		t.Fatal("expected error for short ciphertext")
	}
}
