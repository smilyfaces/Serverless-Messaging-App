package transport

import (
	"errors"
	"net"
	"time"
)

type MsgConn interface {
	WriteMsg(msgType MsgType, payload []byte) error
	ReadMsg() (MsgType, []byte, error)
	Close() error
}

type tcpConn struct {
	conn         net.Conn
	readTimeout  time.Duration
	writeTimeout time.Duration
}

// ensure tcpConn matches interface
var _ MsgConn = (*tcpConn)(nil)

func newTCPConn(conn net.Conn, readTimeout time.Duration, writeTimeout time.Duration) (*tcpConn, error) {
	if readTimeout == 0 || writeTimeout == 0 {
		return nil, errors.New("1 or more timeouts are 0")
	}

	c := &tcpConn{
		conn:         conn,
		readTimeout:  readTimeout,
		writeTimeout: writeTimeout,
	}

	return c, nil
}

func (c *tcpConn) WriteMsg(msgType MsgType, payload []byte) error {
	c.conn.SetWriteDeadline(time.Now().Add(c.writeTimeout))
	err := WriteFrame(c.conn, msgType, payload)
	if err != nil {
		return err
	}

	return nil
}

func (c *tcpConn) ReadMsg() (MsgType, []byte, error) {
	c.conn.SetReadDeadline(time.Now().Add(c.readTimeout))
	msgTpye, payload, err := ReadFrame(c.conn)
	if err != nil {
		return 0, nil, err
	}

	return msgTpye, payload, nil
}

func (c *tcpConn) Close() error {
	return c.conn.Close()
}
