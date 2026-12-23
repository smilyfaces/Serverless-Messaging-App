package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
)

type packet struct {
	version       byte
	senderIndex   uint32
	receiverIndex uint32
	msgType       MsgType
	payload       []byte
	packetType    packetType
}

// packet types
type packetType byte

const openPacket packetType = 1
const acceptPacket packetType = 2
const dataPacket packetType = 3
const closePacket packetType = 4

const packetVersion = 1

func encodePacket(p packet) ([]byte, error) {
	code := make([]byte, 0)
	code = append(code, byte(p.packetType))

	switch p.packetType {
	case openPacket:
		if p.version != packetVersion {
			return nil, errors.New("invalid packet version")
		}
		if p.senderIndex <= 0 {
			return nil, errors.New("invalid sender index size")
		}
		code = append(code, p.version)
		code = binary.BigEndian.AppendUint32(code, p.senderIndex)
	case acceptPacket:
		if p.senderIndex <= 0 {
			return nil, errors.New("invalid sender index size")
		}
		code = binary.BigEndian.AppendUint32(code, p.senderIndex)
		if p.receiverIndex <= 0 {
			return nil, errors.New("invalid receiver index size")
		}
		code = binary.BigEndian.AppendUint32(code, p.receiverIndex)
	case dataPacket:
		if p.receiverIndex <= 0 {
			return nil, errors.New("invalid receiver index size")
		}
		code = binary.BigEndian.AppendUint32(code, p.receiverIndex)
		code = append(code, byte(p.msgType))
		if len(p.payload) > MaxPayload {
			return nil, errors.New("payload too large")
		}
		code = append(code, p.payload...)
	case closePacket:
		if p.receiverIndex <= 0 {
			return nil, errors.New("invalid receiver index size")
		}
		code = binary.BigEndian.AppendUint32(code, p.receiverIndex)
	default:
		return nil, errors.New("invalid packet type")
	}

	return code, nil
}

func decodePacket(data []byte) (packet, error) {

	if len(data) == 0 {
		return packet{}, errors.New("packet empty")
	}

	var p packet

	pType := data[0]
	switch pType {
	case byte(openPacket):
		if len(data) != 6 {
			return packet{}, errors.New("invalid open packet size, must be 6 bytes")
		}

		pVersion := data[1]
		if pVersion != packetVersion {
			return packet{}, errors.New("invalid packet version")
		}

		pSenderIndex := binary.BigEndian.Uint32(data[2:])
		if pSenderIndex == 0 {
			return packet{}, errors.New("invalid sender index, cannot be 0")
		}

		p.packetType = packetType(pType)
		p.version = pVersion
		p.senderIndex = pSenderIndex
	case byte(acceptPacket):
		if len(data) != 9 {
			return packet{}, errors.New("invalid accept packet size, must be 9 bytes")
		}

		pSenderIndex := binary.BigEndian.Uint32(data[1:5])
		if pSenderIndex == 0 {
			return packet{}, errors.New("invalid sender index, cannot be 0")
		}

		pReceiveIndex := binary.BigEndian.Uint32(data[5:])
		if pReceiveIndex == 0 {
			return packet{}, errors.New("invalid sender index, cannot be 0")
		}

		p.packetType = packetType(pType)
		p.senderIndex = pSenderIndex
		p.receiverIndex = pReceiveIndex
	case byte(dataPacket):
		if len(data) < 6 {
			return packet{}, errors.New("invalid data packet size, must be at least 6 bytes")
		}
		if len(data) > 6+MaxPayload {
			return packet{}, errors.New("invalid data packet size, payload too large")
		}

		pReceiveIndex := binary.BigEndian.Uint32(data[1:5])
		if pReceiveIndex == 0 {
			return packet{}, errors.New("invalid sender index, cannot be 0")
		}

		pMsgType := byte(data[5])
		switch pMsgType {
		case byte(MsgHandshake):
			p.msgType = MsgHandshake
		case byte(MsgHello):
			p.msgType = MsgHello
		case byte(MsgPing):
			p.msgType = MsgPing
		case byte(MsgText):
			p.msgType = MsgText
		default:
			return packet{}, errors.New("invalid message type")
		}

		p.packetType = packetType(pType)
		p.payload = bytes.Clone(data[6:])
		p.receiverIndex = pReceiveIndex
	case byte(closePacket):
		if len(data) != 5 {
			return packet{}, errors.New("invalid close packet size, must be 5 bytes")
		}

		pReceiveIndex := binary.BigEndian.Uint32(data[1:5])
		if pReceiveIndex == 0 {
			return packet{}, errors.New("invalid sender index, cannot be 0")
		}

		p.packetType = packetType(pType)
		p.receiverIndex = pReceiveIndex
	default:
		return packet{}, errors.New("invalid packet type")
	}

	return p, nil
}
