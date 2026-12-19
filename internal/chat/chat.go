package chat

import (
	"Serverless-Messaging-App/internal/identity"
	"Serverless-Messaging-App/internal/noise"
	"Serverless-Messaging-App/internal/transport"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

type Identity struct {
	Name      string
	DeviceKey *ecdh.PrivateKey
	Cert      identity.Certificate
}

type PeerInfo struct {
	Name        string
	Tag         string
	IdentityKey ed25519.PublicKey
}

type Message struct {
	Text string
	At   time.Time
}

type Conversation struct {
	conn      net.Conn
	ss        *noise.Session
	peerInfo  PeerInfo
	msgs      chan Message
	done      chan struct{}
	closing   chan struct{}
	closeOnce sync.Once
	err       error
}

var ErrEmptyMessage = errors.New("chat: empty message")

const readTimeout = 15 * time.Second
const pingInterval = 5 * time.Second
const writeTimeout = 10 * time.Second

func MakeIdentity(name string, deviceKey *ecdh.PrivateKey, cert identity.Certificate) Identity {
	iden := Identity{
		Name:      name,
		DeviceKey: deviceKey,
		Cert:      cert,
	}

	return iden
}

func Start(conn net.Conn, initiator bool, id Identity) (*Conversation, error) {

	//handshake
	ss, err := noise.Hankshake(conn, initiator, id.DeviceKey, id.Cert)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to estabilish handshake: %w", err)
	}

	//username / hello exchange
	user := id.Name
	conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	err = ss.Send(conn, transport.MsgHello, []byte(user))
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("error sending hello message: %w", err)
	}

	conn.SetReadDeadline(time.Now().Add(readTimeout))
	msgType, msg, err := ss.Recive(conn)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		conn.Close()
		return nil, fmt.Errorf("connection timed out: %w", err)
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("error recieving message: %w", err)
	}
	if msgType != transport.MsgHello {
		conn.Close()
		return nil, errors.New("invalid message type")
	}

	//peer username
	peerName := string(msg)
	if len(peerName) == 0 {
		conn.Close()
		return nil, errors.New("peer name is empty")
	}
	if len(peerName) > identity.MaxDeviceNameLen {
		conn.Close()
		return nil, errors.New("peer name too large")
	}

	peerTag := identity.Tag(ss.PeerCert.IdentityPublicKey)

	peerInfo := PeerInfo{
		Name:        peerName,
		Tag:         peerTag,
		IdentityKey: ss.PeerCert.IdentityPublicKey,
	}

	conversation := &Conversation{
		conn:     conn,
		ss:       ss,
		peerInfo: peerInfo,
		msgs:     make(chan Message, 32),
		done:     make(chan struct{}),
		closing:  make(chan struct{}),
	}

	//starts go runitues that run in background
	go conversation.pingLoop()
	go conversation.readLoop()

	return conversation, nil
}

func (c *Conversation) pingLoop() {
	// keepalive: send a ping regularly so the peer's read deadline doesn't expire
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if err := c.write(transport.MsgPing, nil); err != nil {
				return // connection is gone; the reader will report it
			}
		case <-c.closing:
			return
		case <-c.done:
			return
		}
	}
}

func (c *Conversation) readLoop() {
	//read background loop
	defer close(c.done)
	defer close(c.msgs)
	for {
		c.conn.SetReadDeadline(time.Now().Add(readTimeout))
		msgType, msg, err := c.ss.Recive(c.conn)
		if err != nil {
			if c.closingStarted() {
				return
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				c.err = fmt.Errorf("connection timed out: %w", err)
				return
			}
			if errors.Is(err, transport.ErrPeerClosed) {
				c.err = fmt.Errorf("peer disconnected")
				return
			}
			c.err = fmt.Errorf("connection error: %w", err)
			return
		}

		switch {
		case msgType == transport.MsgText:
			select {
			case c.msgs <- Message{Text: string(msg), At: time.Now()}:
			case <-c.closing:
				return
			}
		case msgType == transport.MsgPing:
		default:
			//fmt.Println(">> unknown message type")
		}
	}
}

// fixes timeout for each write instance
func (c *Conversation) write(msgType transport.MsgType, payload []byte) error {
	c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	return c.ss.Send(c.conn, msgType, payload)
}

// uses select to see wether the chat close has started or not
func (c *Conversation) closingStarted() bool {
	select {
	case <-c.closing:
		return true
	default:
		return false
	}
}

func (c *Conversation) Send(text string) error {
	if len(text) == 0 {
		return fmt.Errorf("message failed to send: %w", ErrEmptyMessage)
	}

	err := c.write(transport.MsgText, []byte(text))
	if err != nil {
		return fmt.Errorf("message failed to send: %w", err)
	}
	return nil
}

// accesors for private values in conversation
func (c *Conversation) Messages() <-chan Message {
	return c.msgs
}

func (c *Conversation) Peer() PeerInfo {
	return c.peerInfo
}

func (c *Conversation) Done() <-chan struct{} {
	return c.done
}

// only valid after Done() is closed
func (c *Conversation) Err() error {
	return c.err
}

// Close ends the conversation and waits until the reader goroutine has
// exited. It is safe to call more than once, and safe to call after the
// peer has already disconnected. Only the first call does the work and
// can return an error; later calls just wait and return nil.
func (c *Conversation) Close() error {
	// Declared out here so the closure below can set it. Do takes a
	// func() with no return value, so this is how the error gets out.
	var err error

	// closeOnce guarantees this block runs at most once. Closing an
	// already-closed channel panics, so a second Close must skip it.
	c.closeOnce.Do(func() {
		// Signal "we are shutting down on purpose" first, so that when
		// the reader's Receive fails below, it knows this isn't a real
		// error and exits without setting c.err.
		close(c.closing)

		// Closing the connection unblocks the reader if it's waiting in
		// Receive. The ping loop also stops, because it watches closing.
		err = c.conn.Close()
	})

	// Wait for the reader to finish. This is outside the Once so every
	// caller waits, and it returns at once if done is already closed.
	// After this line, c.msgs is closed and c.err is safe to read.
	<-c.done

	return err
}
