package transport

import (
	"errors"
	"fmt"
	"net"
	"strconv"
)

const DEF_PORT = ":9000"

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

func ValidateAddress(addrs string) (string, string, error) {
	host, port, err := net.SplitHostPort(addrs)
	strconv.ParseUint(host, 10, 16)
	strconv.ParseUint(port, 10, 16)
	if err != nil {
		return "", "", err
	}

	if len(host) == 0 {
		return "", "", errors.New("host empty")
	}

	if len(port) == 0 {
		port = DEF_PORT
	}

	return host, port, nil
}
