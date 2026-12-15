package identity

import (
	_ "embed"
	"strings"
)

//go:embed english.txt
var wordlistRaw string

var (
	wordlist  []string       // index -> word (for making phrases)
	wordIndex map[string]int // word -> index (for restoring)
)

func init() {
	wordlist = strings.Fields(wordlistRaw) // splits on newlines, handles \r\n too
	if len(wordlist) != 2048 {
		panic("bip39 wordlist must have 2048 words")
	}
	wordIndex = make(map[string]int, 2048)
	for i, w := range wordlist {
		wordIndex[w] = i
	}
}
