package identity

import (
	"crypto/ecdh"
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
	DeviceKey []byte `json:"deviceKey"`
}

func SaveIdentity(path string, name string, priv ed25519.PrivateKey, device *ecdh.PrivateKey) error {
	// Get the public key and the 32-byte seed from the private key
	pub := priv.Public().(ed25519.PublicKey)
	seed := priv.Seed()
	privDevice := device.Bytes()

	// Fill in the struct that will be written to the file
	stored := Stored{
		Version:   2,
		Name:      name,
		PublicKey: pub,
		Seed:      seed,
		DeviceKey: privDevice,
	}

	err := writeJSON(path, stored, 0o600)
	if err != nil {
		return fmt.Errorf("saving device identity: %w", err)
	}

	return nil
}

var ErrNotFound = errors.New("file note found: ")

func LoadIdentity(path string) (Stored, ed25519.PrivateKey, *ecdh.PrivateKey, error) {
	var s Stored

	//check if json file exists
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Stored{}, nil, nil, fmt.Errorf("%w: %s", ErrNotFound, filepath.Base(path))
	}
	if err != nil {
		return Stored{}, nil, nil, err
	}

	//check if json file is valid
	err = json.Unmarshal(data, &s)
	if err != nil {
		return Stored{}, nil, nil, fmt.Errorf("file %s is corrupted: %w", filepath.Base(path), err)
	}

	// 3. Are the fields sensible?
	if s.Version != 2 {
		return Stored{}, nil, nil, fmt.Errorf("unsupported version %d", s.Version)
	}
	if len(s.Seed) != ed25519.SeedSize || len(s.PublicKey) != ed25519.PublicKeySize {
		return Stored{}, nil, nil, errors.New("identity file has wrong key sizes")
	}

	// 4. Does the seed rebuild the stored public key?
	priv := ed25519.NewKeyFromSeed(s.Seed)
	pub := priv.Public().(ed25519.PublicKey)
	if !pub.Equal(ed25519.PublicKey(s.PublicKey)) {
		return Stored{}, nil, nil, errors.New("public key does not match seed")
	}

	deviceKey, err := ecdh.X25519().NewPrivateKey(s.DeviceKey)
	if err != nil {
		return Stored{}, nil, nil, fmt.Errorf("device key not valid: %w", err)
	}

	return s, priv, deviceKey, nil
}

func ClearIdentity(path string) {
	err := os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Println("No account to clear.")
	} else if err != nil {
		fmt.Println("Could not delete account:", err)
	} else {
		fmt.Println("Account cleared.")
	}
}

func ClearDevices(path string) {
	err := os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Println("No list to clear.")
	} else if err != nil {
		fmt.Println("Could not delete device list:", err)
	} else {
		fmt.Println("Devices cleared.")
	}
}

func SaveDeviceList(path string, list DeviceList, expected ed25519.PublicKey) error {
	err := VerifyDeviceList(list, expected)
	if err != nil {
		return fmt.Errorf("device list could not be verified: %w", err)
	}
	err = writeJSON(path, list, 0o600)
	if err != nil {
		return fmt.Errorf("device list could not be saved: %w", err)
	}

	return nil
}

func LoadSavedDeviceList(path string, expected ed25519.PublicKey) (DeviceList, error) {
	var l DeviceList

	//check if json file exists
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return DeviceList{}, fmt.Errorf("%w: %s", ErrNotFound, filepath.Base(path))
	}
	if err != nil {
		return DeviceList{}, err
	}

	//check if json file is valid
	err = json.Unmarshal(data, &l)
	if err != nil {
		return DeviceList{}, fmt.Errorf("file %s is corrupted: %w", filepath.Base(path), err)
	}

	//check if devicelist is valid
	err = VerifyDeviceList(l, expected)
	if err != nil {
		return DeviceList{}, fmt.Errorf("invlid device list: %w", err)
	}

	return l, nil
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

func writeJSON(path string, value any, perm os.FileMode) error {
	// Convert the struct to indented JSON text
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}

	// Make sure the folder (e.g. keys/) exists
	folder := filepath.Dir(path)
	err = os.MkdirAll(folder, 0o700)
	if err != nil {
		return err
	}

	temp := path + ".tmp"

	os.Remove(temp)

	// Write a temp file to avoid file curruption
	err = os.WriteFile(temp, data, perm)
	if err != nil {
		os.Remove(temp)
		return err
	}

	// Rename temp file, and delete temp file if rename fails
	err = os.Rename(temp, path)
	if err != nil {
		os.Remove(temp)
		return err
	}

	return nil
}
