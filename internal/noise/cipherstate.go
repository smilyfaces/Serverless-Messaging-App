package noise

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

type CipherState struct {
	aead         cipher.AEAD
	nonceCounter uint64
}

func NewCipherState(key []byte) (*CipherState, error) {
	newKey, err := chacha20poly1305.New(key)
	if err != nil {
		return &CipherState{}, fmt.Errorf("converting aead key : %w", err)
	}
	cipherState := CipherState{
		aead:         newKey,
		nonceCounter: 0,
	}

	return &cipherState, nil
}

func (c *CipherState) Encrypt(ad []byte, plaintText []byte) ([]byte, error) {
	//realleastically never hit
	if c.nonceCounter == math.MaxUint64 {
		return nil, errors.New("max amount of messages sent")
	}

	//create nonce and use nonceCounter on last 8 bytes (abittrary)
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], c.nonceCounter)

	//actual encryption part
	cipher := c.aead.Seal(nil, nonce, plaintText, ad)
	c.nonceCounter += 1

	return cipher, nil
}

func (c *CipherState) Decrypt(ad []byte, cipherText []byte) ([]byte, error) {
	if c.nonceCounter == math.MaxUint64 {
		return nil, errors.New("max amount of recived sent")
	}

	//build nonce
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], c.nonceCounter)

	//decrypted message
	plainText, err := c.aead.Open(nil, nonce, cipherText, ad)
	if err != nil {
		return nil, fmt.Errorf("decrypting message: %w", err)
	}

	c.nonceCounter += 1

	return plainText, nil
}
