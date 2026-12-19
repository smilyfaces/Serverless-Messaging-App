package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

type MsgType byte

const MsgHello MsgType = 1
const MsgText MsgType = 2
const MsgPing MsgType = 3
const MsgHandshake MsgType = 4

// 1 MiB
const MaxPayload = 1 << 20
const Version = 1
const headerSize = 6

var ErrFrameTooLarge = errors.New("messaage too large")
var ErrBadVersion = errors.New("invalid header version")
var ErrPeerClosed = errors.New("transport: peer closed connection")

func WriteFrame(w io.Writer, msgType MsgType, payload []byte) error {

	if len(payload) > MaxPayload {
		return fmt.Errorf("writing frame: %w", ErrFrameTooLarge)
	}

	//what is actually written
	buffer := make([]byte, headerSize+len(payload))

	//length of payload
	binary.BigEndian.PutUint32(buffer[0:4], uint32(len(payload)))
	buffer[4] = Version
	buffer[5] = byte(msgType)

	copy(buffer[headerSize:], payload)

	//write/send message
	_, err := w.Write(buffer)
	if err != nil {
		return fmt.Errorf("writing frame: %w", err)
	}

	return nil
}

func ReadFrame(r io.Reader) (MsgType, []byte, error) {
	//read the header of the frame and check for errors
	header := make([]byte, headerSize)
	_, err := io.ReadFull(r, header[:])
	if errors.Is(err, io.EOF) {
		return 0, nil, fmt.Errorf("peer closed connection: %w", ErrPeerClosed)
	}
	if err != nil {
		return 0, nil, fmt.Errorf("reading frame: %w", err)
	}

	//ensure length of frame is correct size
	length := binary.BigEndian.Uint32(header[0:4])

	if length > MaxPayload {
		return 0, nil, fmt.Errorf("reading frame: %w", ErrFrameTooLarge)
	}

	version := header[4]

	if version != Version {
		return 0, nil, fmt.Errorf("reading frame: %w", ErrBadVersion)
	}

	//read payload and return msgtype and text
	msgType := header[5]

	payload := make([]byte, length)
	_, err = io.ReadFull(r, payload)
	if errors.Is(err, io.EOF) {
		return 0, nil, fmt.Errorf("peer closed connection: %w", ErrPeerClosed)
	}
	if err != nil {
		return 0, nil, fmt.Errorf("reading frame: %w", err)
	}

	return MsgType(msgType), payload, nil
}
