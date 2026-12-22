package transport

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const DEF_PORT = ":9000"
const groupAddrStr = "239.255.42.99:9999"

func LocalIPs() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("listing network interfaces: %w", err)
	}

	var result []string
	for _, iface := range ifaces {
		// Skip adapters that are off, and loopback (127.0.0.1).
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue // one broken adapter shouldn't hide the others
		}

		for _, addr := range addrs {
			// net.Addr is an interface; the concrete type holds the IP.
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			default:
				continue
			}

			// Keep IPv4 only, and drop "no real network" addresses.
			if ip.To4() == nil || ip.IsLinkLocalUnicast() {
				continue
			}

			result = append(result, iface.Name+": "+ip.String())
		}
	}

	return result, nil
}

func ValidateAddress(addrs string) (string, error) {
	s := addrs
	if net.ParseIP(s) != nil || !strings.Contains(s, ":") {
		s = net.JoinHostPort(s, DEF_PORT)
	}

	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("invalid address %q: %w", addrs, err)
	}

	if len(host) == 0 {
		return "", errors.New("host empty")
	}

	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return "", fmt.Errorf("invalid address %q: %w", addrs, err)
	}

	return s, nil
}
