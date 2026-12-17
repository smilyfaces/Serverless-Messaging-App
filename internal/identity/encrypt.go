package identity

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const saltSize = 16
const nonceSize = 24
const passes = 3
const memory = 64 * 1024
const threads = 4
const keylen = 32
const saltOffset = len(magic) + 1 + 4 + 4 + 1
const nonceOffset = len(magic) + 1 + 4 + 4 + 1 + saltSize
const headerSize = nonceOffset + nonceSize

// serveless messagagin key file
const magic = "SVLMSGK"
const headerFormatVersion = 1

var ErrWrongPassphrase = errors.New("wrong passphrase or corrupted file")

func encrypt(phrase string, data []byte) ([]byte, error) {

	//create salt
	salt := make([]byte, saltSize)
	rand.Read(salt)

	//create key and cipher
	key := argon2.IDKey([]byte(phrase), salt, passes, memory, threads, keylen)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}

	//create nonce
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)

	//make binary header for text
	header := make([]byte, 0)
	header = append(header, []byte(magic)...)
	header = append(header, headerFormatVersion)
	header = binary.BigEndian.AppendUint32(header, uint32(passes))
	header = binary.BigEndian.AppendUint32(header, uint32(memory))
	header = append(header, threads)
	header = append(header, salt...)
	header = append(header, nonce...)

	//seal plain text with aead
	encryptedText := aead.Seal(nil, nonce, data, header)

	//add header to encrypted text
	return append(header, encryptedText...), nil
}

func decrypt(phrase string, file []byte) ([]byte, error) {

	//check if file is large enough to contain header + encrypted text
	if len(file) < headerSize+chacha20poly1305.Overhead {
		return nil, errors.New("file not valid size")
	}

	//check if magic matches
	if string(file[:len(magic)]) != magic {
		return nil, errors.New("invalid encryption type")
	}

	//check if version matches
	if file[len(magic)] != headerFormatVersion {
		return nil, errors.New("invalid format version")
	}

	cipherText := file[headerSize:]

	//recreate file header
	fileHeader := file[:headerSize]
	fileSalt := fileHeader[saltOffset:nonceOffset]
	fileNonce := fileHeader[nonceOffset : nonceOffset+nonceSize]
	filePasses := fileHeader[len(magic)+1 : len(magic)+1+4]
	fileMemory := fileHeader[len(magic)+1+4 : len(magic)+1+4+4]
	fileThreads := fileHeader[len(magic)+1+4+4 : len(magic)+1+4+4+1]

	p := binary.BigEndian.Uint32(filePasses)
	m := binary.BigEndian.Uint32(fileMemory)
	t := fileThreads[0]

	// Only accept the settings this app writes. Checked before IDKey,
	// because a bad file could otherwise panic (threads 0) or use huge memory.
	if p != passes || m != memory || t != threads {
		return nil, errors.New("unsupported encryption settings")
	}

	//create key and cipher
	key := argon2.IDKey([]byte(phrase), fileSalt, p, m, t, keylen)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}

	plaintext, err := aead.Open(nil, fileNonce, cipherText, fileHeader)
	if err != nil {
		return nil, ErrWrongPassphrase
	}

	return plaintext, nil
}
