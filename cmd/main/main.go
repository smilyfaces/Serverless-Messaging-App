package main

import (
	"Serverless-Messaging-App/internal/identity"
	"bufio"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const APPNAME string = "MessagingApp"

// ---------------------------------------------------------------------------
// Navigation
// ---------------------------------------------------------------------------

// nav is what a menu action tells the menu loop to do next. Returning a value
// instead of calling os.Exit deep inside a menu keeps all "where do we go now"
// decisions in one place (main), which makes the flow easy to follow and change.
type nav int

const (
	stay    nav = iota // redraw the current menu
	back               // leave the current menu, return to the one that opened it
	restart            // go back to startup and re-check the identity file
	quit               // exit the program
)

// menuOption is one line of a menu: the key the user types, the text shown,
// and the function to run. To add a menu entry, add one line to a table.
type menuOption struct {
	key    string
	label  string
	action func() nav
}

// app holds what every menu needs, so menus can be methods instead of
// functions with ever-growing parameter lists.
type app struct {
	in         *bufio.Reader
	dataDir    string
	keyPath    string
	devicePath string
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

func main() {
	dir, err := dataDir()
	if err != nil {
		// Without a data folder nothing else can work, so stop here.
		fmt.Fprintln(os.Stderr, "Could not set up data folder:", err)
		os.Exit(1)
	}
	fmt.Println("Current Path:", dir)

	a := &app{
		in:         bufio.NewReader(os.Stdin),
		dataDir:    dir,
		keyPath:    filepath.Join(dir, "keys", "identity.json"),
		devicePath: filepath.Join(dir, "devices", "device_list.json"),
	}

	// Each pass re-reads the identity file and shows the menu that fits its
	// state. Menus return "restart" after anything that changes the file
	// (create, restore, logout), so the next pass picks up the new state.
	for {
		if a.start() == quit {
			return
		}
	}
}

// start picks the first menu based on what LoadIdentity reports.
func (a *app) start() nav {
	stored, privateKey, deviceKey, err := identity.LoadIdentity(a.keyPath)

	// A switch with no value ("switch {") runs the first case that is true.
	// errors.Is also matches errors that were wrapped with fmt.Errorf("...: %w", err).
	switch {
	case err == nil:
		fmt.Println("Welcome back", stored.Name+"#"+identity.Tag(stored.PublicKey))
		return a.checkDeviceList(stored, privateKey, deviceKey)

	case errors.Is(err, identity.ErrNotFound):
		return a.loginMenu()

	// Suggestion: export a sentinel like
	//     var ErrUnsupportedVersion = errors.New("unsupported identity file version")
	// from the identity package, return it (wrapped with %w) from the version
	// check, and add a case here with a friendlier message, e.g.
	//     case errors.Is(err, identity.ErrUnsupportedVersion):
	//         fmt.Println("Your identity file is from an older version of the app.")
	//         return a.recoveryMenu()

	default:
		// Anything else means the file exists but can't be used: corrupt,
		// old format, bad permissions... Offer a way out instead of looping.
		fmt.Println("Problem with identity file:", err)
		return a.recoveryMenu()
	}
}

// ---------------------------------------------------------------------------
// Menus (each one is just a title and a table of options)
// ---------------------------------------------------------------------------

func (a *app) loginMenu() nav {
	return a.runMenu("Welcome", []menuOption{
		{"1", "Generate Identity", a.createIdentity},
		{"2", "Login Using Another Device", a.todo("login using another device")},
		{"3", "Recover Account Using Identity Phrase", a.restoreIdentity},
		{"q", "Quit", func() nav { return quit }},
	})
}

// recoveryMenu is shown when identity.json exists but couldn't be loaded.
func (a *app) recoveryMenu() nav {
	return a.runMenu("Identity file problem", []menuOption{
		{"1", "Restore From Recovery Phrase", a.restoreIdentity},
		{"2", "Delete Identity File And Start Fresh", a.deleteAndStartFresh},
		{"q", "Quit", func() nav { return quit }},
	})
}

func (a *app) appMenu() nav {
	return a.runMenu("Main menu", []menuOption{
		{"1", "Friends", a.todo("friends")},
		{"2", "Account", func() nav { return submenu(a.accountMenu()) }},
		{"q", "Quit", func() nav { return quit }},
	})
}

func (a *app) accountMenu() nav {
	return a.runMenu("Account", []menuOption{
		{"1", "Change Username", a.todo("change username")},
		{"2", "Logout/Clear Account", a.logout},
		{"3", "Login To Another Device", a.todo("login to another device")},
		{"b", "Back", func() nav { return back }},
	})
}

// runMenu prints the options, reads a choice, and runs the matching action
// until an action returns something other than "stay".
func (a *app) runMenu(title string, options []menuOption) nav {
	for {
		fmt.Println()
		fmt.Println("==", title, "==")
		for _, opt := range options {
			fmt.Printf("%s. %s\n", opt.key, opt.label)
		}

		choice, err := a.prompt("Choose an option: ")
		if err != nil {
			return inputFailed(err)
		}

		opt, ok := findOption(options, strings.ToLower(choice))
		if !ok {
			clear()
			fmt.Println("Please choose a valid option")
			continue
		}

		clear()
		if next := opt.action(); next != stay {
			return next
		}
	}
}

func findOption(options []menuOption, key string) (menuOption, bool) {
	for _, opt := range options {
		if opt.key == key {
			return opt, true
		}
	}
	return menuOption{}, false
}

// submenu runs a nested menu from inside a parent's action. "back" only
// closes the nested menu, so the parent should keep running ("stay");
// restart and quit pass straight through to main.
func submenu(result nav) nav {
	if result == back {
		return stay
	}
	return result
}

// todo returns a placeholder action for features that aren't built yet.
func (a *app) todo(feature string) func() nav {
	return func() nav {
		fmt.Println("TODO:", feature, "is not implemented yet")
		return stay
	}
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

func (a *app) createIdentity() nav {
	phrase, privateKey, err := identity.GenerateNewKey()
	if err != nil {
		fmt.Println("Failed to generate identity:", err)
		return stay
	}

	fmt.Println("Identity Successfully Generated")
	fmt.Println("Please Write Down The Following Phrase, It Is Required For Account Recovery:")
	fmt.Println()
	fmt.Println("   ", phrase)
	fmt.Println()

	if err := a.confirmUntilYes("Enter y once you have written it down: "); err != nil {
		return inputFailed(err)
	}

	return a.finishSetup(privateKey)
}

func (a *app) restoreIdentity() nav {
	line, err := a.prompt("Please Enter Recovery Phrase: ")
	if err != nil {
		return inputFailed(err)
	}

	privateKey, err := identity.Restore(strings.ToLower(line))
	if err != nil {
		fmt.Println("Could not restore identity:", err)
		return stay // let them try again or pick another option
	}

	// TODO Message, Friendlist, and Username Recovery (Using node network to
	// send request for messages, usernames, devices, and so on) retrieves any
	// messages or friends as they log on (use DHT for offline recovery)
	fmt.Println("Account Successfully Recovered!")

	return a.finishSetup(privateKey)
}

// finishSetup is the part create and restore share: device key, display
// name, save. It returns restart on success so main reloads the file from
// disk, which also proves the saved file can be read back.
func (a *app) finishSetup(privateKey ed25519.PrivateKey) nav {
	deviceKey, err := identity.NewDeviceKey()
	if err != nil {
		fmt.Println("Failed to generate device key:", err)
		return stay
	}

	username, err := a.askDisplayName()
	if err != nil {
		return inputFailed(err)
	}

	// Saves username, identity seed, and device key.
	if err := identity.SaveIdentity(a.keyPath, username, privateKey, deviceKey); err != nil {
		fmt.Println("Save failed:", err)
		return stay // nothing was saved, so don't pretend we're logged in
	}

	fmt.Println("Identity saved to", filepath.Dir(a.keyPath))

	return a.repairDeviceList(privateKey, deviceKey)
}

func (a *app) checkDeviceList(stored identity.Stored, privateKey ed25519.PrivateKey, deviceKey *ecdh.PrivateKey) nav {
	_, err := identity.LoadSavedDeviceList(a.devicePath, stored.PublicKey)
	switch {
	case err == nil:
		return a.appMenu()
	case errors.Is(err, identity.ErrNotFound):
		return a.repairDeviceList(privateKey, deviceKey)
	default:
		fmt.Println("Your device list could not be loaded:", err)

		ok, err := a.confirm("Generate a new device list for this device? (y/n): ")
		if err != nil {
			return inputFailed(err)
		}
		if !ok {
			fmt.Println("Can't continue without a valid device list.")
			return quit
		}

		return a.repairDeviceList(privateKey, deviceKey)
	}

}

func (a *app) repairDeviceList(privateKey ed25519.PrivateKey, deviceKey *ecdh.PrivateKey) nav {
	var name string
	var err error
	//prompt user to get device name
	for {
		name, err = a.prompt("Please Give This Device A Name: ")
		if err != nil {
			return inputFailed(err)
		}
		if len(name) > 0 && len(name) <= identity.MaxDeviceNameLen {
			break
		}
		fmt.Println("Device name must be between 1 and 64 bytes")
	}

	//generate new certificate
	cert, err := identity.GenerateCertificate(privateKey, name, deviceKey)
	if err != nil {
		fmt.Println("Failed to generate device certificate:", err)
		return quit
	}

	//create new device list
	list, err := identity.NewDeviceList(privateKey, cert)
	if err != nil {
		fmt.Println("Failed to generate new device certificate list:", err)
		return quit
	}

	//check if save goes through
	if err := identity.SaveDeviceList(a.devicePath, list, privateKey.Public().(ed25519.PublicKey)); err != nil {
		fmt.Println("Devicelist Save failed:", err)
		return quit // saved identity, but need to restart to attempt to reload identity
	}

	fmt.Println("Device certificate and list saved to", filepath.Dir(a.devicePath))

	return restart
}

func (a *app) logout() nav {
	ok, err := a.confirm("Enter y to confirm logout (this account cannot be recovered without its phrase): ")
	if err != nil {
		return inputFailed(err)
	}
	if !ok {
		return stay
	}
	// TODO: ClearIdentity returns nothing, so a failed delete goes unnoticed.
	// Consider having it return the error from os.Remove and checking it here.
	identity.ClearDevices(a.devicePath)
	identity.ClearIdentity(a.keyPath)
	fmt.Println("Logged out.")
	return restart // startup will now find no identity and show the login menu
}

func (a *app) deleteAndStartFresh() nav {
	ok, err := a.confirm("This deletes your identity file. Without your phrase the account is gone. Enter y to confirm: ")
	if err != nil {
		return inputFailed(err)
	}
	if !ok {
		return stay
	}
	// TODO: ClearIdentity returns nothing, so a failed delete goes unnoticed.
	// Consider having it return the error from os.Remove and checking it here.
	identity.ClearIdentity(a.keyPath)
	fmt.Println("Identity file deleted.")
	return restart
}

// ---------------------------------------------------------------------------
// Input helpers
// ---------------------------------------------------------------------------

// prompt prints msg and returns the trimmed line the user typed.
func (a *app) prompt(msg string) (string, error) {
	fmt.Print(msg)
	line, err := a.in.ReadString('\n')
	if err != nil {
		// If input ends without a final newline, ReadString returns the text
		// AND io.EOF. Use the text now; the next read will report EOF.
		if errors.Is(err, io.EOF) && line != "" {
			return strings.TrimSpace(line), nil
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// confirm asks a yes/no question once. Only "y" counts as yes.
func (a *app) confirm(msg string) (bool, error) {
	answer, err := a.prompt(msg)
	if err != nil {
		return false, err
	}
	return strings.ToLower(answer) == "y", nil
}

// confirmUntilYes keeps asking until the user types y.
func (a *app) confirmUntilYes(msg string) error {
	for {
		ok, err := a.confirm(msg)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
}

// askDisplayName keeps asking until the name isn't empty.
func (a *app) askDisplayName() (string, error) {
	for {
		name, err := a.prompt("Please Enter A Displayname: ")
		if err != nil {
			return "", err
		}
		name = strings.ToLower(name)
		if name != "" {
			return name, nil
		}
		fmt.Println("Display name can't be empty.")
	}
}

// inputFailed handles a failed read. Once stdin is closed (EOF, e.g. Ctrl+D
// or piped input running out) every later read fails instantly too, so
// "stay" here would spin forever. Quitting is the only safe choice.
func inputFailed(err error) nav {
	if !errors.Is(err, io.EOF) {
		fmt.Println("Error reading input:", err)
	}
	fmt.Println()
	return quit
}

func clear() {
	//fmt.Print("\033[H\033[3J")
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
