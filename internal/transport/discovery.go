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

	d.wg.Add(1)
	if announce {
		d.wg.Go(func() {
			defer d.wg.Done()
			d.announce(ctx)
		})
	} else {
		d.wg.Go(func() {
			defer d.wg.Done()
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
	ifi, err := net.InterfaceByName("Wi-Fi")
	if err != nil {
		d.report(fmt.Errorf("defining interface: %w", err))
		return
	}
	conn, err := net.ListenMulticastUDP("udp4", ifi, d.groupAddr)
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
	ifi, err := net.InterfaceByName("Wi-Fi")
	if err != nil {
		d.report(fmt.Errorf("finding interface: %w", err))
		return
	}
	localIP, err := interfaceIPv4(ifi)
	if err != nil {
		d.report(err)
		return
	}

	// Binding to the Wi-Fi IP makes Windows send the multicast out Wi-Fi.
	conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: localIP}, d.groupAddr)
	if err != nil {
		d.report(fmt.Errorf("dialing udp: %w", err))
		return
	}

	ticker := time.NewTicker(d.interval)
	defer conn.Close()
	defer ticker.Stop()
	//send annoucment once before ticker
	if _, err := conn.Write(d.pkt); err != nil {
		d.report(fmt.Errorf("writing packet: %w", err))
	}
	for {
		select {
		case <-ticker.C:
			//send annoucment every ticker
			if _, err := conn.Write(d.pkt); err != nil || ctx.Err() != nil {
				d.report(fmt.Errorf("writing packet: %w", err))
			}
			//debug testing
			//fmt.Println("sent announcement")
		case <-ctx.Done():
			return
		}

	}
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

	annoucment := Annoucment{
		name:       name,
		tag:        tag,
		deviceName: deviceName,
		chatPort:   chatPort,
	}

	return annoucment, nil
}

func checkString(data []byte, lengthLoc int) (string, int, error) {
	if lengthLoc > len(data) {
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
