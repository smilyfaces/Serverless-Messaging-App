package noise

import (
	"Serverless-Messaging-App/internal/identity"
	"Serverless-Messaging-App/internal/transport"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

type Session struct {
	sendMu      sync.Mutex
	sendState   *CipherState
	reciveState *CipherState
	PeerCert    identity.Certificate
}

func (s *Session) Send(conn net.Conn, msgType transport.MsgType, plaintext []byte) error {
	//ensures nonce counts stay in sync so decryption doesnt fail
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if len(plaintext) > transport.MaxPayload-chacha20poly1305.Overhead {
		return fmt.Errorf("encrypting message: %w", transport.ErrFrameTooLarge)
	}

	//encrypt message
	cipherText, err := s.sendState.Encrypt(nil, plaintext)
	if err != nil {
		return fmt.Errorf("encrypting message: %w", err)
	}

	//send message
	err = transport.WriteFrame(conn, msgType, cipherText)
	if err != nil {
		return fmt.Errorf("sending message: %w", err)
	}

	return nil
}

const readTimeout = 15 * time.Second

func (s *Session) Recive(conn net.Conn) (transport.MsgType, []byte, error) {
	conn.SetReadDeadline(time.Now().Add(readTimeout))
	msgTpye, cipherText, err := transport.ReadFrame(conn)
	if err != nil {
		return 0, nil, fmt.Errorf("reciving message: %w", err)
	}

	plainText, err := s.reciveState.Decrypt(nil, cipherText)
	if err != nil {
		return 0, nil, fmt.Errorf("decryting message: %w", err)
	}

	return msgTpye, plainText, nil
}
