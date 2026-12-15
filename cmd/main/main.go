package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

func main() {
	reader := bufio.NewReader(os.Stdin)

	running := true
	for running {
		fmt.Println("1. Generate Identity")
		fmt.Println("2. Login Using Another Device")
		fmt.Println("3. Recover Account Using Identity Phrase")
		fmt.Println("q. Quit")
		fmt.Print("Choose an option: ")
		line, err := reader.ReadString('n')

		if err != nil {
			fmt.Println("Error!", err)
			return
		}

		choice := strings.TrimSpace(string(line))
		switch choice {
		case "1":
			fmt.Println("identity placeholder")
		case "2":
			fmt.Println("login placeholder")
		case "3":
			fmt.Println("recovery placeholder")
		case "q":
			running = false
		default:
			fmt.Println("please choose a valid option")
		}

	}

}
