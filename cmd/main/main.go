package main

import (
	"Serverless-Messaging-App/internal/chat"
	"Serverless-Messaging-App/internal/identity"
	"Serverless-Messaging-App/internal/transport"
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"
)

const APPNAME string = "MessagingApp"
const minPassphraseLen int = 8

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
	in            *bufio.Reader
	dataDir       string
	keyPath       string
	devicePath    string
	certPath      string
	passphrase    string
	listenAddress string
	name          string
	publicKey     []byte
	deviceCert    identity.Certificate
	deviceKey     *ecdh.PrivateKey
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
		in:            bufio.NewReader(os.Stdin),
		dataDir:       dir,
		keyPath:       filepath.Join(dir, "keys", "identity.key"),
		devicePath:    filepath.Join(dir, "devices", "device_list.json"),
		certPath:      filepath.Join(dir, "devices", "device_cert.json"),
		listenAddress: transport.DEF_PORT,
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

const maxUnlockAttempts = 5

func (a *app) start() nav {
	_, err := os.Stat(a.keyPath)
	if errors.Is(err, fs.ErrNotExist) {
		return a.loginMenu()
	}
	if err != nil {
		// Exists but can't be checked, e.g. a permissions problem.
		fmt.Println("Could not access identity file:", err)
		return a.recoveryMenu()
	}

	if a.passphrase != "" {
		stored, privateKey, deviceKey, err := identity.LoadIdentity(a.keyPath, a.passphrase)
		if err == nil {
			return a.enter(stored, privateKey, deviceKey)
		}
		a.passphrase = ""
	}

	for attempt := 1; attempt <= maxUnlockAttempts; attempt++ {
		phrase, err := a.readPassphrase("Passphrase (or q to go back): ")
		if err != nil {
			return inputFailed(err)
		}
		if phrase == "q" {
			return a.recoveryMenu()
		}

		stored, privateKey, deviceKey, err := identity.LoadIdentity(a.keyPath, phrase)
		switch {
		case err == nil:
			a.passphrase = phrase // needed later to re-encrypt on save
			return a.enter(stored, privateKey, deviceKey)

		case errors.Is(err, identity.ErrWrongPassphrase):
			fmt.Printf("Wrong passphrase (%d/%d)\n", attempt, maxUnlockAttempts)
			continue

		case errors.Is(err, identity.ErrNotFound):
			// Shouldn't happen since the caller checked, but the file
			// could vanish in between.
			return a.loginMenu()

		default:
			// Corrupt file, old format, bad permissions: retrying won't help.
			fmt.Println("Problem with identity file:", err)
			return a.recoveryMenu()
		}
	}

	fmt.Println("Too many failed attempts.")
	return a.recoveryMenu()
}

// readPassphrase reads a line without echoing it to the terminal.
func (a *app) readPassphrase(prompt string) (string, error) {
	fmt.Print(prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println() // the user's Enter isn't echoed
	if err != nil {
		return "", err
	}
	return string(b), nil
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
	return a.runMenu("Recovery Options", []menuOption{
		{"1", "Restore From Recovery Phrase", a.restoreIdentity},
		{"2", "Delete Identity File And Start Fresh", a.deleteAndStartFresh},
		{"q", "Quit", func() nav { return quit }},
	})
}

func (a *app) appMenu() nav {
	return a.runMenu("Main menu", []menuOption{
		{"1", "Friends", a.todo("friends")},
		{"2", "Account", func() nav { return submenu(a.accountMenu()) }},
		{"3", "Local Host Connection", func() nav { return submenu(a.connectionMenu()) }},
		{"q", "Quit", func() nav { return quit }},
	})
}

func (a *app) connectionMenu() nav {
	return a.runMenu("Connection", []menuOption{
		{"1", "Listen", a.listen},
		{"2", "Dial", a.dial},
		{"3", "Nearby Devices", a.nearby},
		{"b", "Back", func() nav { return back }},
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

func (a *app) enter(stored identity.Stored, privateKey ed25519.PrivateKey, deviceKey *ecdh.PrivateKey) nav {
	fmt.Println("Welcome back", stored.Name+"#"+identity.Tag(stored.PublicKey))
	a.name = stored.Name
	a.publicKey = stored.PublicKey
	a.deviceKey = deviceKey
	return a.checkDeviceList(stored, privateKey, deviceKey)
}

func (a *app) dial() nav {
	response, err := a.prompt("please input an address (host:port): ")
	if err != nil {
		return inputFailed(err)
	}

	address, err := transport.ValidateAddress(response)
	if err != nil {
		fmt.Printf("invalid address: %s, input something like 192.168.1.23:9000\n", err)
		return stay
	}

	return a.connectTo(address)
}

func (a *app) nearby() nav {
	disc, err := transport.New(a.name, identity.Tag(a.publicKey),
		a.deviceCert.DeviceName, a.listenAddress)
	if err != nil {
		fmt.Println("Could not start discovery:", err)
		return stay
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disc.Start(ctx, false)
	defer disc.Stop()

	fmt.Println("Looking for devices...")
	time.Sleep(transport.AnnouceInterval + 1) // give peers one interval to announce

	for {
		printDiscoveryErrors(disc)

		peers := disc.Peers()
		fmt.Println()
		fmt.Println("== Nearby Devices ==")
		if len(peers) == 0 {
			fmt.Println("(none found yet)")
		}
		for i, p := range peers {
			label := sanitize(p.Name + "#" + p.PeerKey.Tag + " (" + p.PeerKey.Device + ")")
			fmt.Printf("%d. %s\n", i+1, label)
		}
		fmt.Println("r. Refresh")
		fmt.Println("b. Back")

		choice, err := a.prompt("Choose an option: ")
		if err != nil {
			return inputFailed(err)
		}

		switch strings.ToLower(choice) {
		case "r":
			continue
		case "b":
			return stay
		}

		n, err := strconv.Atoi(choice)
		if err != nil || n < 1 || n > len(peers) {
			fmt.Println("Please choose a valid option")
			continue
		}

		disc.Stop() // done browsing once we pick someone
		return a.connectTo(peers[n-1].Addr.String())
	}
}

// printDiscoveryErrors prints any queued discovery errors without blocking.
func printDiscoveryErrors(d *transport.Discovery) {
	for {
		select {
		case err := <-d.Errors():
			fmt.Println("discovery:", err)
		default:
			return
		}
	}
}

// connectTo dials address, runs the handshake, and opens the chat.
// Shared by manual dial and Nearby Devices.
func (a *app) connectTo(address string) nav {
	fmt.Println("dialing", address)

	iden := chat.MakeIdentity(a.name, a.deviceKey, a.deviceCert)
	conv, err := chat.Connect(address, iden)
	if err != nil {
		fmt.Println("Failed to dial:", err)
		return stay
	}

	a.printPeer(conv.Peer())

	return a.localHostMessage(conv)
}

func (a *app) listen() nav {
	//find and print local addresses
	localips, err := transport.LocalIPs()
	if err != nil {
		fmt.Println(err)
		return stay
	}

	if len(localips) == 0 {
		fmt.Println("No local IPs found, check your connection")
		//return stay
	}

	fmt.Println("listening on local addresses:")
	for _, l := range localips {
		fmt.Println(l + a.listenAddress)
	}

	//waits for ctrl+c and passes it to acceptone
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	//create identity struct and listen for other client
	iden := chat.MakeIdentity(a.name, a.deviceKey, a.deviceCert)

	//discovery, multicasting to network
	dis, err := transport.New(a.name, identity.Tag(a.publicKey), a.deviceCert.DeviceName, a.listenAddress)
	if err != nil {
		fmt.Println("Could not start discovery:", err)
		return stay
	}

	//start discovery annoucments
	dis.Start(ctx, true)

	//print discovery errors as they appear
	go func() {
		for {
			select {
			case err := <-dis.Errors():
				fmt.Println("discovery:", err)
			case <-ctx.Done():
				return
			}
		}
	}()

	//stop discovery if function crashes or returns to avoid memory leaks
	defer dis.Stop()

	//tcp connection
	conv, err := chat.Listen(ctx, a.listenAddress, iden)
	ctxStop := ctx.Err() != nil

	//if error and cancel arrive together
	printDiscoveryErrors(dis)
	stop()
	if err != nil {
		if ctxStop {
			fmt.Println("Stopped listening")
			return stay
		}
		fmt.Println("Failed to connect:", err)
		return stay
	}

	a.printPeer(conv.Peer())

	return a.localHostMessage(conv)
}

func (a *app) printPeer(p chat.PeerInfo) {
	fmt.Println("successfully connected to", sanitize(p.Name+"#"+p.Tag), "("+sanitize(p.DeviceName)+")")
}

func (a *app) localHostMessage(conv *chat.Conversation) nav {
	defer conv.Close()
	go func() {
		peer := conv.Peer().Name + "#" + conv.Peer().Tag
		peer = sanitize(peer)
		for m := range conv.Messages() {
			msg := sanitize(m.Text)
			fmt.Printf("%s %s >> %s \n", m.At.Format("15:04"), peer, msg)
		}
		<-conv.Done()
		err := conv.Err()
		if err != nil {
			fmt.Printf("%s, press enter to continue: ", err)
		} else {
			fmt.Printf("peer disconnected, press enter to continue: ")
		}
	}()
	//write loop
	for {
		select {
		case <-conv.Done():
			return stay
		default:
		}

		msg, err := a.prompt("(/quit to quit) > ")
		if err != nil {
			return inputFailed(err)
		}

		if msg == "/quit" {
			return stay
		}

		err = conv.Send(msg)
		if errors.Is(err, chat.ErrEmptyMessage) {
			continue
		}
		if err != nil {
			fmt.Println("message failed to send:", err)
			return stay
		}
	}

}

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

	var phrase string
	for {
		phrase, err = a.readPassphrase("Please Enter a Passphrase (this will be used to login on startup): ")
		if err != nil {
			return inputFailed(err)
		}
		if len(phrase) < minPassphraseLen {
			fmt.Printf("Passphrase must be at least %d characters.\n", minPassphraseLen)
			continue
		}

		confirmPhrase, err := a.readPassphrase("Please Confirm Your Passphrase: ")
		if err != nil {
			return inputFailed(err)
		}
		if phrase == confirmPhrase {
			break
		}

		ok, err := a.confirm("Passphrases did not match. Retry? (n cancels setup and discards this identity) (y/n)")
		if err != nil {
			return inputFailed(err)
		}
		if !ok {
			fmt.Println("Setup cancelled. Nothing was saved.")
			return stay
		}
	}

	// Saves username, identity seed, and device key.
	if err := identity.SaveIdentity(a.keyPath, phrase, username, privateKey, deviceKey); err != nil {
		fmt.Println("Save failed:", err)
		return stay // nothing was saved, so don't pretend we're logged in
	}

	a.passphrase = phrase

	fmt.Println("Identity saved to", filepath.Dir(a.keyPath))

	return a.repairDeviceList(privateKey, deviceKey)
}

func (a *app) checkDeviceList(stored identity.Stored, privateKey ed25519.PrivateKey, deviceKey *ecdh.PrivateKey) nav {
	_, err := identity.LoadSavedDeviceList(a.devicePath, stored.PublicKey)
	switch {
	case err == nil:
		cert, err := identity.LoadCertificate(a.certPath)
		if errors.Is(err, identity.ErrNotFound) {
			return a.repairDeviceList(privateKey, deviceKey)
		}
		if err != nil {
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
		a.deviceCert = cert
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

	err = identity.SaveCertifcate(a.certPath, cert)
	if err != nil {
		fmt.Println("Failed to save new device certificate:", err)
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
	//confirmation
	ok, err := a.confirm("Enter y to confirm logout (this account cannot be recovered without its phrase): ")
	if err != nil {
		return inputFailed(err)
	}
	if !ok {
		return stay
	}

	//clear devices
	err = identity.ClearDevices(a.devicePath)
	if err != nil && !errors.Is(err, identity.ErrNotFound) {
		fmt.Println("Error clearing devices:", err)
		return stay
	}

	//clear identity
	err = identity.ClearIdentity(a.keyPath)
	if err != nil && !errors.Is(err, identity.ErrNotFound) {
		fmt.Println("Error clearing identity:", err)
		return stay
	}
	a.passphrase = ""
	a.deviceKey = nil
	a.deviceCert = identity.Certificate{}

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

	//clear devices
	err = identity.ClearDevices(a.devicePath)
	if err != nil && !errors.Is(err, identity.ErrNotFound) {
		fmt.Println("Error clearing devices:", err)
		return stay
	}
	fmt.Println("Device file deleted.")
	//clear identity
	err = identity.ClearIdentity(a.keyPath)
	if err != nil && !errors.Is(err, identity.ErrNotFound) {
		fmt.Println("Error clearing identity:", err)
		return stay
	}

	fmt.Println("Identity file deleted.")

	a.passphrase = ""
	return restart
}

// ---------------------------------------------------------------------------
// Input helpers
// ---------------------------------------------------------------------------

// sanitize makes text from a peer safe to print in a terminal. It drops
// control characters (escape sequences, carriage returns) and Unicode
// format characters (like right-to-left override), and turns newlines
// and tabs into spaces so multi-line messages stay readable.
func sanitize(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return -1 // drop it
		default:
			return r
		}
	}, text)
}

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
		if len(name) > identity.MaxDeviceNameLen {
			fmt.Println("Display name too large.")
			continue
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
