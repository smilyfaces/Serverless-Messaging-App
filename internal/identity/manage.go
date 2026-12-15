package identity

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type Stored struct {
	Version   int    `json:"version"`
	Name      string `json:"name"`
	PublicKey []byte `json:"publicKey"` // []byte is written as base64 text
	Seed      []byte `json:"seed"`
}

func Save(path string, name string, priv ed25519.PrivateKey) error {
	// Get the public key and the 32-byte seed from the private key
	pub := priv.Public().(ed25519.PublicKey)
	seed := priv.Seed()

	// Fill in the struct that will be written to the file
	stored := Stored{
		Version:   1,
		Name:      name,
		PublicKey: pub,
		Seed:      seed,
	}

	// Convert the struct to indented JSON text
	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return err
	}

	// Make sure the folder (e.g. keys/) exists
	folder := filepath.Dir(path)
	err = os.MkdirAll(folder, 0o700)
	if err != nil {
		return err
	}

	// Write the file (only you can read and write it)
	err = os.WriteFile(path, data, 0o600)
	if err != nil {
		return err
	}

	return nil
}

var ErrNoIdentity = errors.New("no identity file")

func Load(path string) (Stored, ed25519.PrivateKey, error) {
	var s Stored

	//check if json file exists
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil, ErrNoIdentity
	}
	if err != nil {
		return s, nil, err
	}

	//check if json file is valid
	err = json.Unmarshal(data, &s)
	if err != nil {
		return s, nil, fmt.Errorf("identity file is corrupted: %w", err)
	}

	// 3. Are the fields sensible?
	if s.Version != 1 {
		return s, nil, fmt.Errorf("unsupported version %d", s.Version)
	}
	if len(s.Seed) != ed25519.SeedSize || len(s.PublicKey) != ed25519.PublicKeySize {
		return s, nil, errors.New("identity file has wrong key sizes")
	}

	// 4. Does the seed rebuild the stored public key?
	priv := ed25519.NewKeyFromSeed(s.Seed)
	pub := priv.Public().(ed25519.PublicKey)
	if !pub.Equal(ed25519.PublicKey(s.PublicKey)) {
		return s, nil, errors.New("public key does not match seed")
	}

	return s, priv, nil
}

func Clear(path string) {
	err := os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Println("No account to clear.")
	} else if err != nil {
		fmt.Println("Could not delete account:", err)
	} else {
		fmt.Println("Account cleared.")
	}
}

func Restore(phrase string) (ed25519.PrivateKey, error) {

	err := checkPhrase(phrase)
	if err != nil {
		return nil, err
	}

	normalizedPhrase := strings.Join(strings.Fields(strings.ToLower(phrase)), "")

	privateKey, err := generateKeyFromPhrase(normalizedPhrase)
	if err != nil {
		return nil, err
	}

	return privateKey, err
}
