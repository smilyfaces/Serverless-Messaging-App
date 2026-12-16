package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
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
const maxDeviceNameLen = 64
const deviceKeySize = 32

type Certificate struct {
	CertVersion       int    `json:"certVersion"`
	IdentityPublicKey []byte `json:"identityPublicKey"`
	DevicePublicKey   []byte `json:"devicePublicKey"`
	DeviceName        string `json:"deviceName"`
	CreatedAt         int64  `json:"createdAt"`
	Signiture         []byte `json:"signiture"`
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

	if len(deviceName) > maxDeviceNameLen || len(deviceName) == 0 {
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

	certificate.Signiture = ed25519.Sign(idenPrivKey, signBytes(certificate))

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

	if len(cert.DeviceName) > maxDeviceNameLen || len(cert.DeviceName) == 0 {
		return errors.New("invalid device name length")
	}

	if cert.CreatedAt <= 0 {
		return errors.New("invalid time stamp")
	}

	if len(cert.Signiture) != ed25519.SignatureSize {
		return errors.New("invalid signiture size")
	}

	if !ed25519.Verify(ed25519.PublicKey(cert.IdentityPublicKey), signBytes(cert), cert.Signiture) {
		return errors.New("certificate signature does not match")
	}

	return nil
}

const formatVersion = 1
const lsitDomainLabel = "devicelist-v1"

type DeviceList struct {
	FormatVersion     int           `json:"version"`
	IdentityPublicKey []byte        `json:"identityPublicKey"`
	ListVersion       int           `json:"listVersion"` // []byte is written as base64 text
	Certificates      []Certificate `json:"certificateList"`
	Revoked           [][]byte      `json:"revokedPublicKeys"`
	Signiture         []byte        `json:"siginiture"`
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

	//TODO: Sign Using SignBytes Function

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
	for _, c := range list.Certificates {
		chunck := signBytes(c)
		chunck = append(chunck, c.Signiture...)
		message = binary.BigEndian.AppendUint32(message, uint32(len(chunck)))
	}

	//length of device name, marks where the devicename feild ends
	message = binary.BigEndian.AppendUint64(message, uint64(len(list.Revoked)))
	for _, r := range list.Revoked {
		message = append(message, r...)
	}

	return message

}
