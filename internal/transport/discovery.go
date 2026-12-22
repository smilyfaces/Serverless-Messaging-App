package transport

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

type Discovery struct {
	mu        sync.Mutex
	peers     map[PeerKey]Entry
	self      PeerKey
	interval  time.Duration
	groupAddr *net.UDPAddr
	pkt       []byte
	errs      chan error
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

type Annoucment struct {
	name       string
	tag        string
	deviceName string
	chatPort   uint16
}

type Entry struct {
	Name     string
	PeerKey  PeerKey
	Addr     netip.AddrPort
	LastSeen time.Time
}

type PeerKey struct {
	Tag    string
	Device string
}

const annoucmentMagic = "UDPANC"
const annoucmentVersion = 1
const maxFieldLen = 64
const AnnouceInterval = 5 * time.Second

func New(name string, tag string, deviceName string, chatPort string) (*Discovery, error) {
	if AnnouceInterval <= 0 {
		return nil, errors.New("invalid interval duration")
	}

	groupAddr, err := net.ResolveUDPAddr("udp4", groupAddrStr)
	if err != nil {
		return nil, fmt.Errorf("resolving udp address: %w", err)
	}

	cp := strings.TrimPrefix(chatPort, ":")
	port, err := strconv.ParseUint(cp, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("converting port to integer: %w", err)
	}
	if port == 0 {
		return nil, errors.New("invalid port 0")
	}

	a := Annoucment{
		name:       name,
		tag:        tag,
		deviceName: deviceName,
		chatPort:   uint16(port),
	}

	pkt, err := encode(a)
	if err != nil {
		return nil, fmt.Errorf("encoding annoucment: %w", err)
	}

	self := PeerKey{
		Tag:    tag,
		Device: deviceName,
	}

	d := &Discovery{
		peers:     make(map[PeerKey]Entry),
		self:      self,
		interval:  AnnouceInterval,
		groupAddr: groupAddr,
		pkt:       pkt,
		errs:      make(chan error, 8),
	}

	return d, nil
}

func (d *Discovery) Start(ctx context.Context, announce bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel != nil {
		return
	}

	ctx, d.cancel = context.WithCancel(ctx)

	if announce {
		d.wg.Go(func() {
			d.announce(ctx)
		})
	} else {
		d.wg.Go(func() {
			d.listen(ctx)
		})
	}
}

func (d *Discovery) Stop() {
	d.mu.Lock()
	cancel := d.cancel
	d.cancel = nil
	d.mu.Unlock()

	if cancel == nil {
		return
	}
	cancel()
	d.wg.Wait()
}

func (d *Discovery) Errors() <-chan error {
	return d.errs
}

// accesor that cleans up inactive peers
func (d *Discovery) Peers() []Entry {
	d.mu.Lock()
	defer d.mu.Unlock()
	entries := make([]Entry, 0, len(d.peers))

	//check peers and removes inactive ones
	for k, e := range d.peers {
		if time.Since(e.LastSeen) > 3*d.interval {
			delete(d.peers, k)
		} else {
			entries = append(entries, e)
		}
	}

	//sort peer entries by name
	slices.SortFunc(entries, func(a, b Entry) int {
		return cmp.Or(
			strings.Compare(a.Name, b.Name),
			strings.Compare(a.PeerKey.Tag, b.PeerKey.Tag),
			strings.Compare(a.PeerKey.Device, b.PeerKey.Device),
		)
	})

	return entries
}

// gorutuine to look for peers sending out announcement packets (ignore own packets)
func (d *Discovery) listen(ctx context.Context) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: d.groupAddr.Port})
	if err != nil {
		d.report(fmt.Errorf("connecting to udp: %w", err))
		return
	}
	defer conn.Close()
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	pc := ipv4.NewPacketConn(conn)
	if err := pc.SetMulticastLoopback(true); err != nil {
		d.report(fmt.Errorf("enabling multicast loopback: %w", err))
		return
	}

	ifis, err := multicastInterfaces()
	if err != nil {
		d.report(fmt.Errorf("finding multicast interfaces: %w", err))
		return
	}

	ifiCount := 0
	for _, ifi := range ifis {
		if err := pc.JoinGroup(&ifi, &net.UDPAddr{IP: d.groupAddr.IP}); err != nil {
			fmt.Printf("failed too add interface %s to listeners", ifi.Name)
			d.report(fmt.Errorf("joining networkinterface to group %s: %w", ifi.Name, err))
			continue
		}
		//debug
		//fmt.Printf("added interface %s to listeners", ifi.Name)
		ifiCount += 1
	}

	if ifiCount == 0 {
		d.report(errors.New("unable to join any network interfaces"))
		return
	}

	buffer := make([]byte, 1500)
	for {
		n, src, err := conn.ReadFromUDP(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			d.report(fmt.Errorf("reading from udp: %w", err))
			return
		}

		annoucment, err := decode(buffer[:n])
		//debug testing
		//fmt.Println("decoded packet: ", annoucment)
		if err != nil {
			//debug testing
			//fmt.Println("decoding packet:", err)
			//d.report(fmt.Errorf("decoding packet: %w", err))
			continue
		}

		pk := PeerKey{
			Tag:    annoucment.tag,
			Device: annoucment.deviceName,
		}

		if pk == d.self {
			continue
		}

		addr := netip.AddrPortFrom(src.AddrPort().Addr().Unmap(), annoucment.chatPort)

		d.mu.Lock()
		d.peers[pk] = Entry{
			Name:     annoucment.name,
			PeerKey:  pk,
			Addr:     addr,
			LastSeen: time.Now()}
		d.mu.Unlock()
	}
}

// gorutuine to send out multicast announcements
func (d *Discovery) announce(ctx context.Context) {
	ifis, err := multicastInterfaces()
	if err != nil {
		d.report(fmt.Errorf("finding multicast interfaces: %w", err))
		return
	}

	//loop through each adpator found by multcaseinterface and dial/bind
	ifiConns := make([]*net.UDPConn, 0)
	for _, ifi := range ifis {
		localIP, err := interfaceIPv4(&ifi)
		if err != nil {
			d.report(err)
			continue
		}

		// Binding to each adaptors IP.
		conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: localIP}, d.groupAddr)
		if err != nil {
			d.report(fmt.Errorf("dialing udp interface %s: %w", ifi.Name, err))
			continue
		}
		ifiConns = append(ifiConns, conn)
		defer conn.Close()
	}

	if len(ifiConns) == 0 {
		d.report(errors.New("no adapter available to announce on"))
		return
	}

	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()
	//send annoucment once before ticker
	for _, conn := range ifiConns {
		if _, err := conn.Write(d.pkt); err != nil {
			if ctx.Err() != nil {
				return
			}
			d.report(fmt.Errorf("writing packet: %w", err))
		}
	}
	for {
		select {
		case <-ticker.C:
			//send annoucment every ticker to each connection
			for _, conn := range ifiConns {
				if _, err := conn.Write(d.pkt); err != nil {
					if ctx.Err() != nil {
						return
					}
					d.report(fmt.Errorf("writing packet: %w", err))
					continue
				}
				//debug testing
				//fmt.Println("sent announcement on interface", i)
			}
		case <-ctx.Done():
			return
		}

	}
}

func multicastInterfaces() ([]net.Interface, error) {
	ifis, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("finding network interfaces: %w", err)
	}

	validIfi := make([]net.Interface, 0)
	for _, in := range ifis {
		if (in.Flags&net.FlagUp != 0) && (in.Flags&net.FlagMulticast != 0) && (in.Flags&net.FlagLoopback == 0) {
			_, err = interfaceIPv4(&in)
			if err == nil {
				validIfi = append(validIfi, in)
			}
		}
	}

	if len(validIfi) == 0 {
		return nil, errors.New("no valid network interfaces available")
	}

	return validIfi, nil
}

func interfaceIPv4(ifi *net.Interface) (net.IP, error) {
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				return ip4, nil
			}
		}
	}
	return nil, fmt.Errorf("no IPv4 address on %s", ifi.Name)
}

// report sends err to the error channel without blocking.
// If the buffer is full, the error is dropped.
func (d *Discovery) report(err error) {
	select {
	case d.errs <- err:
	default:
	}
}

// encode announcement packet
func encode(info Annoucment) ([]byte, error) {
	if len(info.name) > maxFieldLen {
		return nil, errors.New("name too long")
	}

	if len(info.tag) > maxFieldLen {
		return nil, errors.New("tag too long")
	}

	if len(info.deviceName) > maxFieldLen {
		return nil, errors.New("device name too long")
	}

	//write magic, version, then fields (lengths first for strings)
	pkt := make([]byte, 0)
	pkt = append(pkt, annoucmentMagic...)
	pkt = append(pkt, annoucmentVersion)

	pkt = append(pkt, byte(len(info.name)))
	pkt = append(pkt, info.name...)

	pkt = append(pkt, byte(len(info.tag)))
	pkt = append(pkt, info.tag...)

	pkt = append(pkt, byte(len(info.deviceName)))
	pkt = append(pkt, info.deviceName...)

	pkt = binary.BigEndian.AppendUint16(pkt, info.chatPort)

	return pkt, nil
}

// decode annoucment packet and check if feilds are valid
func decode(data []byte) (Annoucment, error) {
	if len(data) < 12 {
		return Annoucment{}, errors.New("invalid packet size")
	}

	magic := data[:len(annoucmentMagic)]

	if !bytes.Equal(magic, []byte(annoucmentMagic)) {
		return Annoucment{}, errors.New("invalid magic string")
	}

	version := data[len(magic)]

	if version != annoucmentVersion {
		return Annoucment{}, errors.New("invalid packet version")
	}

	headerLength := len(magic) + 1

	name, next, err := checkString(data, headerLength)
	if err != nil {
		return Annoucment{}, fmt.Errorf("checking name field: %w", err)
	}

	tag, next, err := checkString(data, next)
	if err != nil {
		return Annoucment{}, fmt.Errorf("checking tag field: %w", err)
	}

	deviceName, next, err := checkString(data, next)
	if err != nil {
		return Annoucment{}, fmt.Errorf("checking device name field: %w", err)
	}

	if next+2 > len(data) {
		return Annoucment{}, errors.New("invalid chat port location")
	}

	chatPort := binary.BigEndian.Uint16(data[next:])
	if chatPort == 0 {
		return Annoucment{}, errors.New("invalid chat port 0")
	}

	annoucment := Annoucment{
		name:       name,
		tag:        tag,
		deviceName: deviceName,
		chatPort:   chatPort,
	}

	return annoucment, nil
}

func checkString(data []byte, lengthLoc int) (string, int, error) {
	if lengthLoc >= len(data) {
		return "", 0, errors.New("invalid length location")
	}
	length := int(data[lengthLoc])
	if length > maxFieldLen {
		return "", 0, errors.New("string too long")
	}
	if lengthLoc+1+length > len(data) {
		return "", 0, errors.New("invalid string location")
	}
	field := data[lengthLoc+1 : lengthLoc+1+length]
	return string(field), lengthLoc + 1 + length, nil
}
