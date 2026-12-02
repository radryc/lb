package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBackendStateTransitions(t *testing.T) {
	b := newBackend("10.0.0.1", 8080)
	if got := b.stateValue(); got != stateActive {
		t.Fatalf("initial state = %v, want active", got)
	}
	if got := b.addr(); got != "10.0.0.1:8080" {
		t.Fatalf("addr = %q", got)
	}

	b.markDraining()
	b.markDraining() // idempotent while draining
	if got := b.stateValue(); got != stateDraining {
		t.Fatalf("after markDraining state = %v", got)
	}
	if b.markUnhealthy() != true {
		t.Fatal("markUnhealthy from draining should report a transition")
	}
	if b.markUnhealthy() != false {
		t.Fatal("markUnhealthy is not idempotent")
	}
	// Draining an unhealthy backend must not resurrect it.
	b.markDraining()
	if got := b.stateValue(); got != stateUnhealthy {
		t.Fatalf("markDraining over unhealthy = %v", got)
	}

	b.markActive()
	if got := b.stateValue(); got != stateActive {
		t.Fatalf("after markActive state = %v", got)
	}
}

func TestWriteProxyProtocolV1IPv4(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	clientConn, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer clientConn.Close()

	serverConn, err := lis.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer serverConn.Close()

	// Writing to the accepted socket is readable on the client socket.
	if err := writeProxyProtocolV1(serverConn, clientConn); err != nil {
		t.Fatalf("writeProxyProtocolV1: %v", err)
	}

	line, err := bufio.NewReader(clientConn).ReadString('\n')
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	if !strings.HasPrefix(line, "PROXY TCP4 127.0.0.1 127.0.0.1 ") {
		t.Fatalf("header = %q, want a PROXY TCP4 line", line)
	}
	if !strings.HasSuffix(line, "\r\n") {
		t.Fatalf("header = %q, want CRLF terminator", line)
	}
}

func TestWriteProxyProtocolV1IPv6(t *testing.T) {
	lis, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer lis.Close()

	clientConn, err := net.Dial("tcp6", lis.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer clientConn.Close()

	serverConn, err := lis.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer serverConn.Close()

	if err := writeProxyProtocolV1(serverConn, clientConn); err != nil {
		t.Fatalf("writeProxyProtocolV1: %v", err)
	}
	line, err := bufio.NewReader(clientConn).ReadString('\n')
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	if !strings.HasPrefix(line, "PROXY TCP6 ::1 ::1 ") {
		t.Fatalf("header = %q, want a PROXY TCP6 line", line)
	}
}

func TestWriteProxyProtocolV1RejectsNonTCP(t *testing.T) {
	src, peer := net.Pipe()
	defer src.Close()
	defer peer.Close()

	if err := writeProxyProtocolV1(src, src); err == nil {
		t.Fatal("expected an error for non-TCP client address")
	}
}

func TestWriteProxyProtocolV1PropagatesWriteError(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	clientConn, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer clientConn.Close()
	serverConn, err := lis.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer serverConn.Close()

	wantErr := errors.New("write failed")
	dst := &fakeConn{writeErr: wantErr}
	if err := writeProxyProtocolV1(dst, clientConn); !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
}

// fakeConn only implements the net.Conn methods copyWithIdleDeadline and
// writeProxyProtocolV1 exercise; the embedded nil interface guards the rest.
type fakeConn struct {
	net.Conn
	readChunks [][]byte
	readErr    error
	writeN     int
	writeErr   error
}

func (c *fakeConn) Read(p []byte) (int, error) {
	if len(c.readChunks) == 0 {
		if c.readErr != nil {
			return 0, c.readErr
		}
		return 0, io.EOF
	}
	chunk := c.readChunks[0]
	c.readChunks = c.readChunks[1:]
	n := copy(p, chunk)
	return n, nil
}

func (c *fakeConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.writeN > 0 {
		return c.writeN, nil
	}
	return len(p), nil
}

func (c *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

func TestCopyWithIdleDeadlineBranches(t *testing.T) {
	t.Run("no timeout copies everything", func(t *testing.T) {
		src := &fakeConn{readChunks: [][]byte{[]byte("hello"), []byte(" world")}}
		dst := &fakeConn{}
		n, err := copyWithIdleDeadline(dst, src, 0)
		if err != nil || n != int64(len("hello world")) {
			t.Fatalf("copy = %d, %v", n, err)
		}
	})

	t.Run("short write", func(t *testing.T) {
		src := &fakeConn{readChunks: [][]byte{[]byte("abcdef")}}
		dst := &fakeConn{writeN: 3}
		_, err := copyWithIdleDeadline(dst, src, time.Second)
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("err = %v, want io.ErrShortWrite", err)
		}
	})

	t.Run("write error", func(t *testing.T) {
		wantErr := errors.New("boom")
		src := &fakeConn{readChunks: [][]byte{[]byte("abcdef")}}
		dst := &fakeConn{writeErr: wantErr}
		_, err := copyWithIdleDeadline(dst, src, time.Second)
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
	})

	t.Run("non-EOF read error", func(t *testing.T) {
		wantErr := errors.New("reset")
		src := &fakeConn{readErr: wantErr}
		_, err := copyWithIdleDeadline(&fakeConn{}, src, time.Second)
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
	})
}

func TestPickBackendSelection(t *testing.T) {
	li := &listenerInstance{backends: map[string]*backend{}}
	if got := li.pickBackend(); got != nil {
		t.Fatalf("empty listener picked %v", got)
	}

	draining := newBackend("10.0.0.1", 1)
	draining.markDraining()
	li.backends[backendMapKey("10.0.0.1", 1)] = draining
	if got := li.pickBackend(); got != nil {
		t.Fatalf("listener with only draining backends picked %v", got)
	}

	a := newBackend("10.0.0.2", 2)
	b := newBackend("10.0.0.3", 3)
	li.backends[backendMapKey("10.0.0.2", 2)] = a
	li.backends[backendMapKey("10.0.0.3", 3)] = b

	seen := map[*backend]int{}
	for i := 0; i < 8; i++ {
		picked := li.pickBackend()
		if picked == nil {
			t.Fatal("pickBackend returned nil with active backends")
		}
		seen[picked]++
	}
	if len(seen) != 2 {
		t.Fatalf("round-robin did not reach both backends: %v", seen)
	}
}
