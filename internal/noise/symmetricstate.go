package noise

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

type SymmetricState struct {
	chainKey    []byte
	hash        []byte
	cipherState *CipherState
}

func InitializeSymmetricState(protoclName string) *SymmetricState {

	//both ck and h must be 32 bytes
	//protocolName is the first thing in both, must be the same
	ck := make([]byte, 32)

	//if name is over 32 bytes, use function to cut down to 32
	if len(protoclName) > 32 {
		name := sha256.Sum256([]byte(protoclName))
		ck = name[:]
	} else {
		copy(ck, []byte(protoclName))
	}

	//ensure start is the same as ck
	h := make([]byte, 32)
	copy(h, ck)

	symmetricState := SymmetricState{
		chainKey: ck,
		hash:     h,
	}

	return &symmetricState
}

// this is the A = g^a step of the simplied DH swap
// the purpose of the hash is to track plaintext and ciphertext passed between clients
// if the hashes dont match (ie the A, B, and Certificates dont match) then it crashes
func (s *SymmetricState) MixHash(data []byte) {
	//create new sha256 hasher
	hasher := sha256.New()

	//write the original hash to the new hasher
	hasher.Write(s.hash)

	//write the new data to the original hasher
	hasher.Write(data)

	//Sum hashes together
	s.hash = hasher.Sum(nil)
}

func (s *SymmetricState) MixKey(dhResult []byte) error {

	//mixes curent shared key and dhresult into new key
	//dhresult is the dh output: S, X, Y
	newKey, err := hkdf.Key(sha256.New, dhResult, s.chainKey, "", 64)
	if err != nil {
		return fmt.Errorf("mixing keys: %w", err)
	}

	//shared key
	chainKey := newKey[:32]
	//encryption/decryption key
	cipherKey := newKey[32:]

	//convert cipher key to aead and create new cipherstate
	newCipherState, err := NewCipherState(cipherKey)
	if err != nil {
		return fmt.Errorf("converting cipherkey to aead: %w", err)
	}
	s.cipherState = newCipherState
	s.chainKey = chainKey

	return nil
}

// this is the encryption of E, D, and Certificate in the simplified version
func (s *SymmetricState) EncryptAndHash(plainText []byte) ([]byte, error) {
	//no cipher state so we cant encrypt
	if s.cipherState == nil {
		s.MixHash(plainText)
		return plainText, nil
	}

	//use encryption method from cypherstate to encrypt plaintext with current cipher key from the shared key
	//hash here is the additional information that
	cipherText, err := s.cipherState.Encrypt(s.hash, plainText)
	if err != nil {
		return nil, fmt.Errorf("encrypt and hash: %w", err)
	}

	//record ciphertext in hash transcript
	s.MixHash(cipherText)

	return cipherText, nil
}

func (s *SymmetricState) DecryptAndHash(cipherText []byte) ([]byte, error) {
	//no cipher state so we cant decrypt
	if s.cipherState == nil {
		s.MixHash(cipherText)
		return cipherText, nil
	}

	//decrypt message
	plainText, err := s.cipherState.Decrypt(s.hash, cipherText)
	if err != nil {
		return nil, fmt.Errorf("decrypt and hash: %w", err)
	}

	s.MixHash(cipherText)

	return plainText, nil
}

func (s *SymmetricState) Split() (*CipherState, *CipherState, error) {
	newKey, err := hkdf.Key(sha256.New, nil, s.chainKey, "", 64)
	if err != nil {
		return nil, nil, fmt.Errorf("splitting keys: %w", err)
	}

	initState, err := NewCipherState(newKey[:32])
	if err != nil {
		return nil, nil, fmt.Errorf("creating initiator cipherstate: %w", err)
	}
	respondState, err := NewCipherState(newKey[32:])
	if err != nil {
		return nil, nil, fmt.Errorf("creating responder cipherstate: %w", err)
	}

	return initState, respondState, nil

}
