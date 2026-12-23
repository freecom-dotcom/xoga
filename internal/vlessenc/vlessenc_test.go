package vlessenc

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func randKey(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func tcpPair(t testing.TB) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); ch <- c }()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-ch
	dl := time.Now().Add(20 * time.Second)
	_ = client.SetDeadline(dl)
	_ = server.SetDeadline(dl)
	t.Cleanup(func() { client.Close(); server.Close() })
	return
}

// flaky splits reads arbitrarily and, once armed, fails some of them with a timeout.
type flaky struct {
	net.Conn
	timeouts bool
}

func (f *flaky) Read(b []byte) (int, error) {
	if f.timeouts && mrand.IntN(3) == 0 {
		if len(b) > 1 && mrand.IntN(2) == 0 { // data and error together
			n, err := f.Conn.Read(b[:1])
			if err == nil {
				err = os.ErrDeadlineExceeded
			}
			return n, err
		}
		return 0, os.ErrDeadlineExceeded
	}
	return f.Conn.Read(b[:1+mrand.IntN(len(b))])
}

func readFullRetry(r io.Reader, b []byte) error {
	for n := 0; n < len(b); {
		m, err := r.Read(b[n:min(len(b), n+1+mrand.IntN(20000))])
		n += m
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			return err
		}
	}
	return nil
}

func newTestServer(t testing.TB, dec string) *Server {
	t.Helper()
	s, err := NewServer(dec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func clientFor(s *Server, zero, aes bool) *testClient {
	return &testClient{keys: s.keys, mode: s.mode, zero: zero, useAES: aes}
}

type hsResult struct {
	c   *Conn
	err error
}

func exchange(t *testing.T, s *Server, cl *testClient, size int) *clientConn {
	t.Helper()
	cRaw, sRaw := tcpPair(t)
	fl := &flaky{Conn: sRaw}
	res := make(chan hsResult, 1)
	go func() { c, err := s.Handshake(fl); res <- hsResult{c, err} }()
	cc, err := cl.handshake(cRaw)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	up, down := make([]byte, size), make([]byte, size)
	_, _ = rand.Read(up)
	_, _ = rand.Read(down)
	werr := make(chan error, 2)
	go func() {
		for p := up; len(p) > 0; {
			n := min(len(p), 1+mrand.IntN(30000))
			if _, err := cc.Write(p[:n]); err != nil {
				werr <- err
				return
			}
			p = p[n:]
		}
		werr <- nil
	}()
	r := <-res
	if r.err != nil {
		t.Fatalf("server handshake: %v", r.err)
	}
	fl.timeouts = true
	go func() {
		n, err := r.c.Write(down)
		if err == nil && n != len(down) {
			err = io.ErrShortWrite
		}
		werr <- err
	}()
	gotDown := make(chan error, 1)
	go func() {
		b := make([]byte, size)
		err := readFullRetry(cc, b)
		if err == nil && !bytes.Equal(b, down) {
			err = errors.New("download corrupted")
		}
		gotDown <- err
	}()
	b := make([]byte, size)
	if err := readFullRetry(r.c, b); err != nil {
		t.Fatalf("upload: %v", err)
	}
	if sha256.Sum256(b) != sha256.Sum256(up) {
		t.Fatal("upload corrupted")
	}
	for _, ch := range []chan error{werr, werr, gotDown} {
		if err := <-ch; err != nil {
			t.Fatal(err)
		}
	}
	return cc
}

func TestMatrix(t *testing.T) {
	keys := map[string]string{"x25519": randKey(32), "mlkem": randKey(64), "chain": randKey(32) + "." + randKey(64) + "." + randKey(32)}
	for _, mode := range []string{"native", "xorpub", "random"} {
		for kn, key := range keys {
			for _, ticket := range []string{"0s", "600s", "300-600s"} {
				for _, aes := range []bool{true, false} {
					for _, pad := range []string{"", "100-50-60.50-0-5.70-10-300."} {
						t.Run(fmt.Sprintf("%s/%s/%s/aes=%v/pad=%v", mode, kn, ticket, aes, pad != ""), func(t *testing.T) {
							t.Parallel()
							s := newTestServer(t, Method+"."+mode+"."+ticket+"."+pad+key)
							cl := clientFor(s, true, aes)
							for i := range 3 {
								cc := exchange(t, s, cl, 200000)
								if want := i > 0 && ticket != "0s"; cc.usedZero != want {
									t.Fatalf("connection %d: 0-RTT=%v want %v", i, cc.usedZero, want)
								}
							}
						})
					}
				}
			}
		}
	}
}

func TestReplayRejected(t *testing.T) {
	s := newTestServer(t, Method+".xorpub.600s."+randKey(32))
	cl := clientFor(s, true, true)
	exchange(t, s, cl, 100)
	first := exchange(t, s, cl, 100)
	c, srv := tcpPair(t)
	go func() { _, _ = c.Write(first.helloWire) }()
	if _, err := s.Handshake(srv); !errors.Is(err, ErrReplay) {
		t.Fatalf("got %v", err)
	}
}

// After a restart every client still holds a ticket the new process does not know.
func TestUnknownTicketMakesClientRestart(t *testing.T) {
	for _, mode := range []string{"native", "xorpub", "random"} {
		dec := Method + "." + mode + ".600s." + randKey(32)
		old := newTestServer(t, dec)
		cl := clientFor(old, true, true)
		exchange(t, old, cl, 100)
		s := newTestServer(t, dec)
		c, srv := tcpPair(t)
		res := make(chan error, 1)
		go func() {
			_, err := s.Handshake(srv)
			res <- err
			_, _ = io.Copy(io.Discard, srv)
		}()
		cc, err := cl.handshake(c)
		if err != nil || !cc.usedZero {
			t.Fatal(err)
		}
		if _, err := cc.Write(make([]byte, 3000)); err != nil {
			t.Fatal(err)
		}
		if _, err := cc.Read(make([]byte, 10)); err == nil || !strings.Contains(err.Error(), "invalid record header") {
			t.Fatalf("%s: client must see an invalid header, got %v", mode, err)
		}
		if err := <-res; !errors.Is(err, ErrExpiredTicket) {
			t.Fatalf("server: %v", err)
		}
		cl.expire = time.Time{}
		exchange(t, s, cl, 1000)
	}
}

func TestExpire(t *testing.T) {
	s := newTestServer(t, Method+".native.600s."+randKey(32))
	exchange(t, s, clientFor(s, true, true), 10)
	s.expire(time.Now().Add(11 * time.Minute))
	if len(s.sessions) != 1 {
		t.Fatal("dropped too early")
	}
	s.expire(time.Now().Add(13 * time.Minute))
	if len(s.sessions) != 0 {
		t.Fatal("not dropped")
	}
}

type tamper struct {
	net.Conn
	at int
}

func (c *tamper) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.at >= 0 && c.at < n {
		b[c.at] ^= 1
	}
	c.at -= n
	return n, err
}

func TestTamperedHelloAndRecords(t *testing.T) {
	s := newTestServer(t, Method+".xorpub.0s."+randKey(32))
	for _, at := range []int{0, 15, 16, 47, 48, 65, 66, 500, 1290, 1300, 1320, 1400} {
		c, srv := tcpPair(t)
		go func() { _, _ = clientFor(s, false, true).handshake(c) }()
		if _, err := s.Handshake(&tamper{srv, at}); err == nil {
			t.Fatalf("bit flip at %d accepted", at)
		}
	}
	c, srv := tcpPair(t)
	tc := &tamper{srv, -1}
	go func() {
		cc, err := clientFor(s, false, true).handshake(c)
		if err == nil {
			time.Sleep(50 * time.Millisecond)
			_, _ = cc.Write([]byte("hello"))
			_, _ = cc.Write([]byte("again"))
		}
	}()
	e, err := s.Handshake(tc)
	if err != nil {
		t.Fatal(err)
	}
	tc.at = 7
	for range 2 {
		if n, err := e.Read(make([]byte, 100)); err == nil || n != 0 {
			t.Fatalf("tampered record accepted (n=%d err=%v)", n, err)
		}
	}
}

func TestPenetrate(t *testing.T) {
	for _, mode := range []string{"native", "random"} {
		s := newTestServer(t, Method+"."+mode+".0s."+randKey(32))
		c, srv := tcpPair(t)
		rec := append([]byte{23, 3, 3, 0, 20}, bytes.Repeat([]byte{7}, 20)...)
		go func() {
			cc, err := clientFor(s, false, true).handshake(c)
			if err != nil {
				return
			}
			_, _ = cc.Write([]byte("head+tail"))
			// direct copy: inner TLS records bypass record encryption
			_, _ = cc.Conn.Conn.Write(append([]byte(nil), rec...))
			_, _ = cc.Conn.Conn.Write(append([]byte(nil), rec...))
		}()
		e, err := s.Handshake(srv)
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 5)
		if _, err := io.ReadFull(e, b); err != nil {
			t.Fatal(err)
		}
		raw, rest := e.Penetrate()
		if string(b)+string(rest) != "head+tail" {
			t.Fatalf("%q %q", b, rest)
		}
		got := make([]byte, 2*len(rec))
		if _, err := io.ReadFull(raw, got); err != nil || !bytes.Equal(got, append(append([]byte(nil), rec...), rec...)) {
			t.Fatalf("%s: direct data %x %v", mode, got, err)
		}
	}
}

func TestNewServerRejects(t *testing.T) {
	k := randKey(32)
	for _, d := range []string{"", "none", "x", Method, Method + ".native.600s", Method + ".bad.600s." + k, "aes.native.600s." + k,
		Method + ".native.abc." + k, Method + ".native.-5s." + k, Method + ".native.70000s." + k, Method + ".native.600-300s." + k,
		Method + ".native.600s." + randKey(31), Method + ".native.600s." + randKey(1184), Method + ".native.600s.1-2-3." + k,
		Method + ".native.600s.100-1-2-3." + k, Method + ".native.600s.100-60000-65000.0-0-0.100-1-9000." + k, Method + ".native.600s." + k + ".zz"} {
		s, err := NewServer(d)
		if err == nil {
			s.Close()
			t.Errorf("accepted %q", d)
		} else if strings.Contains(err.Error(), k) {
			t.Errorf("error leaks the key: %v", err)
		}
	}
	if Enabled("") || Enabled(" none ") || !Enabled(Method+".x") {
		t.Error("Enabled")
	}
}

func FuzzHandshake(f *testing.F) {
	servers := []*Server{}
	for _, d := range []string{".native.600s." + randKey(32), ".xorpub.0s." + randKey(64), ".random.600s." + randKey(32) + "." + randKey(64)} {
		servers = append(servers, newTestServer(f, Method+d))
	}
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
	f.Add(make([]byte, 3000))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, s := range servers {
			c, srv := net.Pipe()
			go func() { _, _ = c.Write(b); c.Close() }()
			if _, err := s.Handshake(srv); err == nil {
				t.Fatal("garbage accepted")
			}
			srv.Close()
		}
	})
}

func BenchmarkRead(b *testing.B) {
	s := newTestServer(b, Method+".xorpub.0s."+randKey(32))
	c, srv := tcpPair(b)
	_ = c.SetDeadline(time.Time{})
	go func() {
		cc, err := clientFor(s, false, true).handshake(c)
		for buf := make([]byte, 65536); err == nil; {
			_, err = cc.Write(buf)
		}
	}()
	e, err := s.Handshake(srv)
	if err != nil {
		b.Fatal(err)
	}
	_ = srv.SetDeadline(time.Time{})
	buf := make([]byte, 16384)
	b.SetBytes(8192)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := io.ReadFull(e, buf[:8192]); err != nil {
			b.Fatal(err)
		}
	}
}
