package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const APPNAME string = "MessagingApp"

func main() {

	//Check Folder Structure/Create Folder Prereqs and Set Path
	PATH, _ := dataDir()
	fmt.Println("Current Path: ", PATH)
	reader := bufio.NewReader(os.Stdin)

	running := true
	for running {
		fmt.Println("1. Generate Identity")
		fmt.Println("2. Login Using Another Device")
		fmt.Println("3. Recover Account Using Identity Phrase")
		fmt.Println("q. Quit")
		fmt.Print("Choose an option: ")
		line, err := reader.ReadString('\n')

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

func dataDir() (string, error) {
	path, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(path, APPNAME)

	for _, sub := range []string{"messages", "keys", "devices"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return "", err
		}
	}

	return dir, nil
}
