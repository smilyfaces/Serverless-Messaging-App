package transport

import (
	"context"
	"fmt"
	"net"
	"time"
)

const dialTimeout = 5 * time.Second
const readTimeout = 15 * time.Second
const writeTimeout = 10 * time.Second

func AcceptOne(ctx context.Context, address string) (MsgConn, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", address, err)
	}

	defer listener.Close()

	//waits for ctrl+c, allows user to cancel accept function
	stop := context.AfterFunc(ctx, func() {
		listener.Close()
	})
	defer stop()

	conn, err := listener.Accept()

	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("accepting on %s: %w", address, err)
	}

	if ctx.Err() != nil {
		conn.Close()
		return nil, ctx.Err()
	}

	mc, err := newTCPConn(conn, readTimeout, writeTimeout)
	if err != nil {
		conn.Close()
		return nil, err
	}

	return mc, nil
}

func Dial(address string) (MsgConn, error) {
	conn, err := net.DialTimeout("tcp", address, dialTimeout)
	if err != nil {
		return nil, fmt.Errorf("dialing %s: %w", address, err)
	}

	mc, err := newTCPConn(conn, readTimeout, writeTimeout)
	if err != nil {
		conn.Close()
		return nil, err
	}

	return mc, nil
}
