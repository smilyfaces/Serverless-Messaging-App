package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

func NewDeviceKey() (*ecdh.PrivateKey, error) {
	curve := ecdh.X25519()
	devicePriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	return devicePriv, nil
}

const certVersion = 1
const certDomainLabel = "devicecert-v1"
const MaxDeviceNameLen = 64
const deviceKeySize = 32

const formatVersion = 1
const lsitDomainLabel = "devicelist-v1"

type Certificate struct {
	CertVersion       int    `json:"certVersion"`
	IdentityPublicKey []byte `json:"identityPublicKey"`
	DevicePublicKey   []byte `json:"devicePublicKey"`
	DeviceName        string `json:"deviceName"`
	CreatedAt         int64  `json:"createdAt"`
	Signature         []byte `json:"signature"`
}

func signBytes(cert Certificate) []byte {

	message := make([]byte, 0)

	//version and control check
	message = append(message, certDomainLabel...)

	//certificate version
	message = binary.BigEndian.AppendUint16(message, uint16(cert.CertVersion))

	//identity public key to confirm who its coming from
	message = append(message, cert.IdentityPublicKey...)

	//length of device name, marks where the devicename feild ends
	message = binary.BigEndian.AppendUint16(message, uint16(len(cert.DeviceName)))

	//device name
	message = append(message, cert.DeviceName...)

	//device public key to confirm which device its coming from
	message = append(message, cert.DevicePublicKey...)

	//time it was created/signed
	message = binary.BigEndian.AppendUint64(message, uint64(cert.CreatedAt))

	return message
}

func GenerateCertificate(idenPrivKey ed25519.PrivateKey, deviceName string, devicePrivateKey *ecdh.PrivateKey) (Certificate, error) {

	if len(deviceName) > MaxDeviceNameLen || len(deviceName) == 0 {
		return Certificate{}, errors.New("device name must be 1-64 bytes")
	}

	idenPub := idenPrivKey.Public().(ed25519.PublicKey)
	devicePubKey := devicePrivateKey.PublicKey().Bytes()
	createdAt := time.Now().Unix()

	certificate := Certificate{
		CertVersion:       certVersion,
		IdentityPublicKey: idenPub,
		DevicePublicKey:   devicePubKey,
		DeviceName:        deviceName,
		CreatedAt:         createdAt,
	}

	certificate.Signature = ed25519.Sign(idenPrivKey, signBytes(certificate))

	return certificate, nil
}

func VerifyCertificate(cert Certificate, expected ed25519.PublicKey) error {
	if cert.CertVersion != certVersion {
		return errors.New("incorect certificate version")
	}

	if len(cert.IdentityPublicKey) != ed25519.PublicKeySize {
		return errors.New("invalid public identity key size")
	}

	if !bytes.Equal(cert.IdentityPublicKey, expected) {
		return errors.New("identity key does not match expected identity")
	}

	if len(cert.DevicePublicKey) != deviceKeySize {
		return errors.New("invalid public device key size")
	}

	if len(cert.DeviceName) > MaxDeviceNameLen || len(cert.DeviceName) == 0 {
		return errors.New("invalid device name length")
	}

	if cert.CreatedAt <= 0 {
		return errors.New("invalid time stamp")
	}

	if len(cert.Signature) != ed25519.SignatureSize {
		return errors.New("invalid signature size")
	}

	if !ed25519.Verify(ed25519.PublicKey(cert.IdentityPublicKey), signBytes(cert), cert.Signature) {
		return errors.New("certificate signature does not match")
	}

	return nil
}

type DeviceList struct {
	FormatVersion     int           `json:"formateVersion"`
	IdentityPublicKey []byte        `json:"identityPublicKey"`
	ListVersion       int           `json:"listVersion"` // []byte is written as base64 text
	Certificates      []Certificate `json:"certificateList"`
	Revoked           [][]byte      `json:"revokedPublicKeys"`
	Signature         []byte        `json:"signature"`
}

func NewDeviceList(idenPrivKey ed25519.PrivateKey, cert Certificate) (DeviceList, error) {
	pub := idenPrivKey.Public().(ed25519.PublicKey)
	err := VerifyCertificate(cert, pub)
	if err != nil {
		return DeviceList{}, err
	}

	certificates := []Certificate{cert}

	revoked := make([][]byte, 0)

	deviceList := DeviceList{
		FormatVersion:     formatVersion,
		IdentityPublicKey: pub,
		ListVersion:       1,
		Certificates:      certificates,
		Revoked:           revoked,
	}

	deviceList.Signature = ed25519.Sign(idenPrivKey, signBytesList(deviceList))

	return deviceList, nil
}

func signBytesList(list DeviceList) []byte {
	message := make([]byte, 0)

	//version and control check
	message = append(message, lsitDomainLabel...)

	//list format version
	message = binary.BigEndian.AppendUint16(message, uint16(list.FormatVersion))

	//identity public key to confirm who its coming from
	message = append(message, list.IdentityPublicKey...)

	//List Version
	message = binary.BigEndian.AppendUint64(message, uint64(list.ListVersion))

	//number of device cerficates in list
	message = binary.BigEndian.AppendUint64(message, uint64(len(list.Certificates)))

	//each certificate (signed bytes + signature) and its length
	for _, c := range list.Certificates {
		chunck := signBytes(c)
		chunck = append(chunck, c.Signature...)
		message = binary.BigEndian.AppendUint32(message, uint32(len(chunck)))
		message = append(message, chunck...)
	}

	//length of revoked public keys and each public key revoked
	message = binary.BigEndian.AppendUint64(message, uint64(len(list.Revoked)))
	for _, r := range list.Revoked {
		message = append(message, r...)
	}

	return message
}

func VerifyDeviceList(list DeviceList, expected ed25519.PublicKey) error {

	//check format version
	if list.FormatVersion != formatVersion {
		return errors.New("incorect format version")
	}

	//check identity key size matches
	if len(list.IdentityPublicKey) != ed25519.PublicKeySize {
		return errors.New("invalid public identity key size")
	}

	//check identity like other verify function
	if !bytes.Equal(list.IdentityPublicKey, expected) {
		return errors.New("identity key does not match expected identity")
	}

	//ensure list version is not buffed
	if list.ListVersion <= 0 {
		return errors.New("invalid list version")
	}

	//makes sure the certificates are not empty
	if len(list.Certificates) == 0 {
		return errors.New("empty certificate list")
	}

	//Checks signature size
	if len(list.Signature) != ed25519.SignatureSize {
		return errors.New("invalid signature size")
	}

	//
	for i, c := range list.Certificates {
		err := VerifyCertificate(c, expected)
		if err != nil {
			return fmt.Errorf("certificate %d: %w", i, err)
		}
		//TODO (Optional): Check for duplicates
		for i, r := range list.Revoked {
			if len(r) != 32 {
				return fmt.Errorf("revoked key %d has invalid length %d", i, len(r))
			}
			if bytes.Equal(r, c.DevicePublicKey) {
				return fmt.Errorf("revoked key %d appears in device certificate for %s", i, c.DeviceName)
			}
		}
	}

	if !ed25519.Verify(ed25519.PublicKey(list.IdentityPublicKey), signBytesList(list), list.Signature) {
		return errors.New("list signature does not match")
	}

	return nil
}
