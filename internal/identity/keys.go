package identity

import (
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"strings"
)

// TODO: Generate seed and public key from phrase
func GenerateNewKey() (string, ed25519.PrivateKey, error) {

	//generate phrase
	phrase, err := NewPhrase()
	if err != nil {
		return "", nil, err
	}

	//dervive bip seed
	bip39seed, err := pbkdf2.Key(sha512.New, phrase, []byte("mnemonic"), 2048, 64)
	if err != nil {
		return "", nil, err
	}

	//derrive key seed from first 32 bytes of bip seed
	keySeed := bip39seed[:32]

	//generates public key and glues seed and public key together
	priv := ed25519.NewKeyFromSeed(keySeed)

	//get public key from private key
	//pub := priv.Public().(ed25519.PublicKey)
	return phrase, priv, nil
}

func generateKeyFromPhrase(phrase string) (ed25519.PrivateKey, error) {

	//dervive bip seed
	bip39seed, err := pbkdf2.Key(sha512.New, phrase, []byte("mnemonic"), 2048, 64)
	if err != nil {
		return nil, err
	}

	//derrive key seed from first 32 bytes of bip seed
	keySeed := bip39seed[:32]

	//generates public key and glues seed and public key together
	priv := ed25519.NewKeyFromSeed(keySeed)

	//get public key from private key
	//pub := priv.Public().(ed25519.PublicKey)
	return priv, nil
}

// Generate a username tag (username#<tag>) from public key
func Tag(publicKey ed25519.PublicKey) string {
	hash := sha256.Sum256(publicKey)
	base32Encode := base32.StdEncoding.EncodeToString(hash[:])
	tag := strings.ToLower(base32Encode[:10])

	return tag
}
