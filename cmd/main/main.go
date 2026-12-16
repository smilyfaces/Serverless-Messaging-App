package main

import (
	"Serverless-Messaging-App/internal/identity"
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const APPNAME string = "MessagingApp"

func main() {
	for true {
		//Check Folder Structure/Create Folder Prereqs and Set Path
		PATH, _ := dataDir()
		fmt.Println("Current Path: ", PATH)
		reader := bufio.NewReader(os.Stdin)
		keyPath := filepath.Join(PATH, "keys", "identity.json")

		stored, _, _, err := identity.LoadIdentity(keyPath)
		if errors.Is(err, identity.ErrNoIdentity) {
			loginMenu(reader, PATH)
		} else if err != nil {
			fmt.Println("Problem with identity file:", err)
			// offer to restore from your phrase
		} else {
			fmt.Println("Welcome back ", stored.Name+"#"+identity.Tag(stored.PublicKey))
			running := true
			for running {
				appMenu(reader, keyPath)
			}
		}
	}
}

func clear() {
	//fmt.Print("\033[H\033[3J")
}

func appMenu(reader *bufio.Reader, keyPath string) {
	fmt.Println("1. Friends")
	fmt.Println("2. Account")
	fmt.Println("q. Quit")
	fmt.Print("Choose an option: ")

	line, err := reader.ReadString('\n')

	if err != nil {
		fmt.Println("Error!", err)
		return
	}

	choice := strings.TrimSpace(string(line))
	switch choice {
	case "2":
		clear()
		accountMenu(reader, keyPath)
	case "q":
		clear()
		os.Exit(0)
	}
}

func accountMenu(reader *bufio.Reader, keyPath string) {
	running := true
	for running {
		fmt.Println("1. Change Username")
		fmt.Println("2. Logout/Clear Account")
		fmt.Println("3. Login To Another Device")
		fmt.Println("b. Back")
		fmt.Print("Choose an option: ")

		line, err := reader.ReadString('\n')

		if err != nil {
			fmt.Println("Error!", err)
			running = false
		}

		choice := strings.TrimSpace(string(line))
		switch choice {
		case "2":
			fmt.Print("Enter y to confirm logout (this account cannot be recovered without its phrase): ")
			line, err := reader.ReadString('\n')

			if err != nil {
				fmt.Println("Error!", err)
				return
			}
			confirm := strings.ToLower(strings.TrimSpace(line))

			if confirm == "y" {
				identity.ClearIdentity(keyPath)
				os.Exit(0)
			}
		case "b":
			clear()
			running = false
		}
	}
}

func loginMenu(reader *bufio.Reader, PATH string) {
	menuRunning := true
	for menuRunning {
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
			clear()
			phrase, privateKey, err := identity.GenerateNewKey()
			if err != nil {
				fmt.Println(err)
				return
			}

			fmt.Println("Identity Succesfully Genereated")
			fmt.Println("Please Write Down The Following Phrase, It Is Required For Account Recovery: ", phrase)
			fmt.Print("Press Enter To Continue: ")
			line, err = reader.ReadString('\n')

			if err != nil {
				fmt.Println("Error!", err)
				return
			}

			var confirm string
			for confirm != "y" {
				fmt.Print("Enter y to confirm: ")
				line, err := reader.ReadString('\n')

				if err != nil {
					fmt.Println("Error!", err)
					return
				}
				confirm = strings.ToLower(strings.TrimSpace(line))
			}

			deviceKey, err := identity.NewDeviceKey()
			if err != nil {
				fmt.Println("Failed to Generate Device Key: ", err)
				return
			}

			fmt.Print("Please Enter A Displayname: ")
			username, err := reader.ReadString('\n')
			username = strings.ToLower(strings.TrimSpace(username))

			if err != nil {
				fmt.Println("Error!", err)
				return
			}

			//saves user key, username, and private seed
			keyPath := filepath.Join(PATH, "keys", "identity.json")
			err = identity.SaveIdentity(keyPath, username, privateKey, deviceKey)
			if err != nil {
				fmt.Println("save failed:", err)
			}

			fmt.Println(filepath.Join(PATH, "keys"))
			menuRunning = false
		case "2":
			clear()
			fmt.Println("login placeholder")
		case "3":
			clear()
			fmt.Println("Please Enter Recovery Phrase: ")
			line, err := reader.ReadString('\n')

			if err != nil {
				fmt.Println("Error!", err)
				return
			}
			keyPath := filepath.Join(PATH, "keys", "identity.json")
			phrase := strings.ToLower(strings.TrimSpace(line))
			privateKey, err := identity.Restore(phrase)
			if err != nil {
				fmt.Println("Identity Failed to Generate: ", err)
				return
			}

			//create random devicekey
			deviceKey, err := identity.NewDeviceKey()
			if err != nil {
				fmt.Println("Failed to Generate Device Key: ", err)
				return
			}

			//TODO Message, Friendlist, and Username Recovery (Using node network to send request for messages, usernames, devices, and so on) retrives any messages or friends as they log on (use DHT for offline recovery)
			fmt.Println("Account Succesfully Recovered!")
			fmt.Print("Please Enter A Displayname: ")
			username, err := reader.ReadString('\n')
			username = strings.ToLower(strings.TrimSpace(username))

			if err != nil {
				fmt.Println("Error!", err)
				return
			}

			//saves user key, username, and private seed
			err = identity.SaveIdentity(keyPath, username, privateKey, deviceKey)
			if err != nil {
				fmt.Println("save failed:", err)
			}

			fmt.Println(filepath.Join(PATH, "keys"))
			menuRunning = false
		case "q":
			clear()
			menuRunning = false
			os.Exit(0)
		default:
			clear()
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
