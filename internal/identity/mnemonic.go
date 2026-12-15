package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

func NewPhrase() (string, error) {
	//generates random 16 byte slice
	words := make([]string, 12)

	entropy := make([]byte, 16)
	rand.Read(entropy)

	//appends the first byte of the has to entropy and saves it as bits
	bits := append(entropy, sha256.Sum256(entropy)[0])

	//puts it in string form and removes last 4 bits
	s := ""
	for _, b := range bits {
		s += fmt.Sprintf("%08b", b)
	}
	s = s[:132]

	//generates words from entropy + hash based off of string
	for i := 0; i < 12; i++ {
		idx, err := strconv.ParseInt(s[i*11:(i+1)*11], 2, 64)
		if err != nil {
			return "", err
		}
		words[i] = wordlist[idx]
	}

	wordString := strings.Join(words, " ")

	return wordString, nil
}

func checkPhrase(words string) error {
	wordSlice := strings.Fields(strings.ToLower(words))
	if len(wordSlice) != 12 {
		return fmt.Errorf("expected 12 words, got %d", len(wordSlice))
	}
	s := ""
	for _, w := range wordSlice {
		idx, ok := wordIndex[w] // map[string]int built in wordlist.go
		if !ok {
			return fmt.Errorf("unknown word: %s", w)
		}
		s += fmt.Sprintf("%011b", idx)
	}

	entropy := make([]byte, 16)
	for i := 0; i < 16; i++ {
		b, err := strconv.ParseUint(s[i*8:(i+1)*8], 2, 8)
		if err != nil {
			return err
		}
		entropy[i] = byte(b)
	}

	checksum := sha256.Sum256(entropy)[0] >> 4
	stored, _ := strconv.ParseUint(s[128:], 2, 8) // "1010" -> 10
	if byte(stored) != checksum {
		return errors.New("invalid phrase")
	}
	return nil
}
