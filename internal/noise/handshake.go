package noise

import (
	"Serverless-Messaging-App/internal/identity"
	"Serverless-Messaging-App/internal/transport"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
)

// bytes that both clients start with and or share
const proluge = "MessagingApp/v1"

func Hankshake(conn net.Conn, initiator bool, deviceKey *ecdh.PrivateKey, cert identity.Certificate) (*Session, error) {
	//symmetric state
	ss := InitializeSymmetricState("Noise_XX_25519_ChaChaPoly_SHA256")
	ss.MixHash([]byte(proluge))

	var thierCert identity.Certificate
	var thierPub *ecdh.PublicKey

	if initiator {
		ephPriv, err := writeMsg1(conn, ss)
		if err != nil {
			return nil, fmt.Errorf("writing handshake message 1: %w", err)
		}
		thierPub, thierCert, err = readMsg2(conn, ss, ephPriv)
		if err != nil {
			return nil, fmt.Errorf("reading handshake message 2: %w", err)
		}
		err = writeMsg3(conn, deviceKey, thierPub, ss, cert)
		if err != nil {
			return nil, fmt.Errorf("writing handshake message 3: %w", err)
		}
	} else {
		theirPub, err := readMsg1(conn, ss)
		if err != nil {
			return nil, fmt.Errorf("reading handshake message 1: %w", err)
		}
		ephPriv, err := writeMsg2(conn, ss, theirPub, deviceKey, cert)
		if err != nil {
			return nil, fmt.Errorf("writing handshake message 2: %w", err)
		}
		thierCert, err = readMsg3(conn, ss, ephPriv)
		if err != nil {
			return nil, fmt.Errorf("reading handshake message 3: %w", err)
		}

	}

	c1, c2, err := ss.Split()
	if err != nil {
		return nil, fmt.Errorf("splifftig handshake state: %w", err)
	}
	session := Session{
		reciveState: c1,
		sendState:   c2,
		PeerCert:    thierCert,
	}

	return &session, nil
}

func writeMsg1(conn net.Conn, ss *SymmetricState) (*ecdh.PrivateKey, error) {
	//randomly generated key for first DH swap (a and b)
	ephPriv, err := identity.NewDeviceKey()
	if err != nil {
		return nil, fmt.Errorf("genearting ephemeral key: %w", err)
	}

	//generates the public portion to send to other client (A and B)
	ephPub := ephPriv.PublicKey().Bytes()

	// add our ephemeral public key to the transcript (it's sent in the clear)
	ss.MixHash(ephPub)
	// empty payload: with no key yet this just hashes zero bytes,
	// but the spec requires it so both sides' transcripts match
	_, err = ss.EncryptAndHash(nil)
	if err != nil {
		return nil, fmt.Errorf("hashing public ephemeral key: %w", err)
	}

	//send key
	err = transport.WriteFrame(conn, transport.MsgHandshake, ephPub)
	if err != nil {
		return nil, fmt.Errorf("sending public ephemeral key: %w", err)
	}

	return ephPriv, nil
}

func readMsg1(conn net.Conn, ss *SymmetricState) (*ecdh.PublicKey, error) {
	//recive other clients public key and generate intial shared private key
	msgType, msg, err := transport.ReadFrame(conn)
	if err != nil {
		return nil, fmt.Errorf("reciving public ephemeral key: %w", err)
	}
	if msgType != transport.MsgHandshake {
		return nil, errors.New("invalid message type")
	}

	//hash other clients public key
	ss.MixHash(msg)
	_, err = ss.DecryptAndHash(nil)
	if err != nil {
		return nil, fmt.Errorf("hashing peer's public ephemeral key: %w", err)
	}

	//reconstruct other clients public key
	thierPub, err := ecdh.X25519().NewPublicKey(msg)
	if err != nil {
		return nil, fmt.Errorf("converting bytes to public ephemeral key: %w", err)
	}

	return thierPub, nil
}

func writeMsg2(conn net.Conn, ss *SymmetricState, thierPub *ecdh.PublicKey, deviceKey *ecdh.PrivateKey, cert identity.Certificate) (*ecdh.PrivateKey, error) {
	//randomly generated key for first DH swap (a and b)
	ephPriv, err := identity.NewDeviceKey()
	if err != nil {
		return nil, fmt.Errorf("genearting ephemeral key: %w", err)
	}

	//generates the public portion to send to other client (A and B)
	ephPub := ephPriv.PublicKey().Bytes()

	// add our ephemeral public key to the transcript (it's sent in the clear)
	ss.MixHash(ephPub)

	//generate secret
	sharedKey1, err := ephPriv.ECDH(thierPub)
	if err != nil {
		return nil, fmt.Errorf("computing intial shared private key: %w", err)
	}
	err = ss.MixKey(sharedKey1)
	if err != nil {
		return nil, fmt.Errorf("mixing shared private key: %w", err)
	}

	//generate device public key (g^(b.devicePrivateKey))
	devicePubKey := deviceKey.PublicKey().Bytes()

	//encrypt and hash public device key
	cipherDevicePub, err := ss.EncryptAndHash(devicePubKey)
	if err != nil {
		return nil, fmt.Errorf("encrypting and hashing device public key: %w", err)
	}

	//generate X from simplified version, second DH swpa with device key
	X, err := deviceKey.ECDH(thierPub)
	if err != nil {
		return nil, fmt.Errorf("computing shared' private key: %w", err)
	}

	//chain new dh result to key chain, creates S'
	err = ss.MixKey(X)
	if err != nil {
		return nil, fmt.Errorf("mixing shared' private key: %w", err)
	}

	//encrypt and hash public device certificate
	certificateBytes, err := json.Marshal(cert)
	if err != nil {
		return nil, fmt.Errorf("converting certificate to bytes: %w", err)
	}
	cipherCertificate, err := ss.EncryptAndHash(certificateBytes)
	if err != nil {
		return nil, fmt.Errorf("encrypting and hashing certificate: %w", err)
	}

	//combine B and both encrypted device key and encrypted cipher certificate
	cipherText := make([]byte, 0)
	cipherText = append(cipherText, ephPub...)
	cipherText = append(cipherText, cipherDevicePub...)
	cipherText = append(cipherText, cipherCertificate...)

	//send device public key and certificate
	err = transport.WriteFrame(conn, transport.MsgHandshake, cipherText)
	if err != nil {
		return nil, fmt.Errorf("sending public ephemeral key: %w", err)
	}

	return ephPriv, nil
}

func readMsg2(conn net.Conn, ss *SymmetricState, ephPriv *ecdh.PrivateKey) (*ecdh.PublicKey, identity.Certificate, error) {

	//ensure message is valid
	msgType, msg, err := transport.ReadFrame(conn)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("reciving public ephemeral key: %w", err)
	}
	if msgType != transport.MsgHandshake {
		return nil, identity.Certificate{}, errors.New("invalid message type")
	}
	if len(msg) < 80 {
		return nil, identity.Certificate{}, errors.New("invalid message length")
	}

	thierPubBytes := msg[:32]
	//peer's device public key
	encStatic := msg[32:80]
	//peer's device certificate
	encCert := msg[80:]

	//hash other clients public key
	ss.MixHash(thierPubBytes)

	//reconstruct other clients public key
	thierPub, err := ecdh.X25519().NewPublicKey(thierPubBytes)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("converting bytes to public ephemeral key: %w", err)
	}

	//Compute the shared key for client 1 (S)
	sharedKey1, err := ephPriv.ECDH(thierPub)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("computing intial shared key: %w", err)
	}

	//Mix shared key 1 into key chain
	err = ss.MixKey(sharedKey1)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("hashing peer's public ephemeral key: %w", err)
	}

	//decrypt public device key
	thierPubDeviceKeyBytes, err := ss.DecryptAndHash(encStatic)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("decrypting public device key: %w", err)
	}

	//convert public device key from bytes
	thierPubDeviceKey, err := ecdh.X25519().NewPublicKey(thierPubDeviceKeyBytes)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("converting public device key from bytes: %w", err)
	}

	//computer X from simplified step for client 1
	X, err := ephPriv.ECDH(thierPubDeviceKey)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("computing X: %w", err)
	}

	//add hash X to key chain making S' for client 1
	err = ss.MixKey(X)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("adding X to key chain: %w", err)
	}

	//decrypt cert
	certBytes, err := ss.DecryptAndHash(encCert)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("decrypting peer's certificate: %w", err)
	}

	//convert peer's cert from bytes
	var cert identity.Certificate
	err = json.Unmarshal(certBytes, &cert)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("converting peer's certificate from bytes: %w", err)
	}

	//generate peer's public key from bytes
	peerPubKey := ed25519.PublicKey(cert.IdentityPublicKey)

	//verify peer certificate validitidy
	err = identity.VerifyCertificate(cert, peerPubKey)
	if err != nil {
		return nil, identity.Certificate{}, fmt.Errorf("parsing peer certificate: %w", err)
	}

	//verify peer certificate matches public device key sent by peer
	if !bytes.Equal(cert.DevicePublicKey, thierPubDeviceKeyBytes) {
		return nil, identity.Certificate{}, errors.New("peer's public device key does not match peer's device certificate")
	}

	return thierPub, cert, nil
}

func writeMsg3(conn net.Conn, devicePrivKey *ecdh.PrivateKey, theirPub *ecdh.PublicKey, ss *SymmetricState, cert identity.Certificate) error {
	devicePubKey := devicePrivKey.PublicKey().Bytes()

	//encrypt public device key
	encStatic, err := ss.EncryptAndHash(devicePubKey)
	if err != nil {
		return fmt.Errorf("encrypting public device key: %w", err)
	}

	//compute the final secret or shared key (Y)
	sharedKeyFinal, err := devicePrivKey.ECDH(theirPub)
	if err != nil {
		return fmt.Errorf("computing final shared key: %w", err)
	}

	//add final shared key to key chain (hash(Y, S')) to make S2
	err = ss.MixKey(sharedKeyFinal)
	if err != nil {
		return fmt.Errorf("adding final shared key to key chain: %w", err)
	}

	//convert certifacte to bytes
	certBytes, err := json.Marshal(cert)
	if err != nil {
		return fmt.Errorf("converting client certificate to bytes: %w", err)
	}

	//encrypt certificate
	encCert, err := ss.EncryptAndHash(certBytes)
	if err != nil {
		return fmt.Errorf("encrypting client certificate: %w", err)
	}

	//create message
	msg := make([]byte, 0)
	msg = append(msg, encStatic...)
	msg = append(msg, encCert...)

	//send message
	err = transport.WriteFrame(conn, transport.MsgHandshake, msg)
	if err != nil {
		return fmt.Errorf("sending handshake message 3: %w", err)
	}

	return nil
}

func readMsg3(conn net.Conn, ss *SymmetricState, ephPriv *ecdh.PrivateKey) (identity.Certificate, error) {
	msgType, msg, err := transport.ReadFrame(conn)
	if err != nil {
		return identity.Certificate{}, fmt.Errorf("reciving handshake message 3: %w", err)
	}
	if msgType != transport.MsgHandshake {
		return identity.Certificate{}, errors.New("invalid message type")
	}
	if len(msg) < 80 {
		return identity.Certificate{}, errors.New("invalid message length")
	}

	//decrypt peer's public device key
	dBytes, err := ss.DecryptAndHash(msg[:48])
	if err != nil {
		return identity.Certificate{}, fmt.Errorf("decrypting D: %w", err)
	}

	//convert peers public device key from bytes
	D, err := ecdh.X25519().NewPublicKey(dBytes)
	if err != nil {
		return identity.Certificate{}, fmt.Errorf("converting D from bytes: %w", err)
	}

	//compute final shared key
	sharedKeyFinal, err := ephPriv.ECDH(D)
	if err != nil {
		return identity.Certificate{}, fmt.Errorf("computing final shared key: %w", err)
	}

	//add final shared key to key chain
	err = ss.MixKey(sharedKeyFinal)
	if err != nil {
		return identity.Certificate{}, fmt.Errorf("adding final shared key to key chain: %w", err)
	}

	//ecrypt peer certificate
	certBytes, err := ss.DecryptAndHash(msg[48:])
	if err != nil {
		return identity.Certificate{}, fmt.Errorf("decrypting peer's certificate: %w", err)
	}

	//convert peer certificate from bytes
	var cert identity.Certificate
	err = json.Unmarshal(certBytes, &cert)
	if err != nil {
		return identity.Certificate{}, fmt.Errorf("converting peer's certificate from bytes: %w", err)
	}

	//generate peer's public key from bytes
	peerPubKey := ed25519.PublicKey(cert.IdentityPublicKey)

	//verify peer certificate validitidy
	err = identity.VerifyCertificate(cert, peerPubKey)
	if err != nil {
		return identity.Certificate{}, fmt.Errorf("verrifiying peer certificate: %w", err)
	}

	//verify peer certificate matches public device key sent by peer
	if !bytes.Equal(cert.DevicePublicKey, dBytes) {
		return identity.Certificate{}, errors.New("peer's public device key does not match peer's device certificate")
	}

	return cert, nil

}

func verifyPeer(certBytes []byte, peerStatic []byte) (identity.Certificate, error) {
	var cert identity.Certificate
	json.Unmarshal(certBytes, &cert)

	err := identity.VerifyCertificate(cert, cert.IdentityPublicKey)
	if err != nil {
		return identity.Certificate{}, fmt.Errorf("veriffying certificate: %w", err)
	}

	if !bytes.Equal(cert.DevicePublicKey, peerStatic) {
		return identity.Certificate{}, errors.New("certificate public key does noto match peer static public key")
	}

	return cert, nil
}
