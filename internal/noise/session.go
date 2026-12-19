package noise

import (
	"Serverless-Messaging-App/internal/identity"
	"Serverless-Messaging-App/internal/transport"
	"fmt"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

type Session struct {
	sendMu      sync.Mutex
	sendState   *CipherState
	reciveState *CipherState
	PeerCert    identity.Certificate
}

func (s *Session) Send(mc transport.MsgConn, msgType transport.MsgType, plaintext []byte) error {
	//ensures nonce counts stay in sync so decryption doesnt fail
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if len(plaintext) > transport.MaxPayload-chacha20poly1305.Overhead {
		return fmt.Errorf("encrypting message: %w", transport.ErrFrameTooLarge)
	}

	//encrypt message
	cipherText, err := s.sendState.Encrypt([]byte{byte(msgType)}, plaintext)
	if err != nil {
		return fmt.Errorf("encrypting message: %w", err)
	}

	//send message
	err = mc.WriteMsg(msgType, cipherText)
	if err != nil {
		return fmt.Errorf("sending message: %w", err)
	}

	return nil
}

func (s *Session) Recive(mc transport.MsgConn) (transport.MsgType, []byte, error) {
	msgType, cipherText, err := mc.ReadMsg()
	if err != nil {
		return 0, nil, fmt.Errorf("reciving message: %w", err)
	}

	plainText, err := s.reciveState.Decrypt([]byte{byte(msgType)}, cipherText)
	if err != nil {
		return 0, nil, fmt.Errorf("decryting message: %w", err)
	}

	return msgType, plainText, nil
}
