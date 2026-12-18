package transport

import (
	"context"
	"fmt"
	"net"
	"time"
)

const dialTimeout = 5 * time.Second
const readTimeout = 15 * time.Second

func AcceptOne(ctx context.Context, address string) (net.Conn, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", address, err)
	}

	defer listener.Close()

	//waits for ctrl+c, allows user to cancel accept function
	go func() {
		<-ctx.Done()
		listener.Close()
	}()

	conn, err := listener.Accept()
	if err != nil {
		return nil, fmt.Errorf("accepting on %s: %w", address, err)
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	return conn, nil
}

func Dial(address string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", address, dialTimeout)
	if err != nil {
		return nil, fmt.Errorf("dialing %s: %w", address, err)
	}

	return conn, nil
}
