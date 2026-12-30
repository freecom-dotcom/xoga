package protocol

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// Every HTTP/2 request-body transport must survive a fired read deadline, including one that
// fires in the middle of a frame, and must still be interruptible and closable.
func TestH2StreamsResumeAfterReadTimeout(t *testing.T) {
	hello := []byte("hello")
	naiveFrame := append([]byte{0, 5, 2}, append(append([]byte{}, hello...), 0, 0)...)
	grpcFrame := append([]byte{0, 0, 0, 0, 7, 0x0a, 5}, hello...)
	for name, tc := range map[string]struct {
		frame []byte
		conn  func(net.Conn, http.ResponseWriter, *http.ResponseController, *http.Request) net.Conn
	}{
		"naive": {naiveFrame, func(o net.Conn, w http.ResponseWriter, rc *http.ResponseController, r *http.Request) net.Conn {
			return newNaiveH2Conn(o, w, rc, r.Body)
		}},
		"grpc": {grpcFrame, func(o net.Conn, w http.ResponseWriter, rc *http.ResponseController, r *http.Request) net.Conn {
			return newGRPCConn(o, w, rc, r.Body, false)
		}},
		"xhttp": {hello, func(o net.Conn, w http.ResponseWriter, rc *http.ResponseController, r *http.Request) net.Conn {
			up := newResumeReader(r.Body.Read, func() { abortBody(rc, r.Body) })
			return &xhttpConn{r: up, w: w, rc: rc, wd: writeDeadline{rc: rc}, outer: o, reqCtx: r.Context(), closed: make(chan struct{})}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			result := make(chan error, 1)
			step := make(chan struct{})
			go func() {
				outer, err := ln.Accept()
				if err != nil {
					return
				}
				(&http2.Server{}).ServeConn(outer, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(200)
					rc := http.NewResponseController(w)
					_ = rc.Flush()
					c := tc.conn(outer, w, rc, r)
					result <- func() error {
						// An expired write deadline must not reset a stream that is not writing.
						_ = c.SetWriteDeadline(time.Now().Add(80 * time.Millisecond))
						if _, err := c.Write([]byte("x")); err != nil {
							return err
						}
						b := make([]byte, 16)
						for i := 0; i < 3; i++ {
							at := time.Now()
							_ = c.SetReadDeadline(at.Add(60 * time.Millisecond))
							n, err := c.Read(b)
							if name == "xhttp" && n == 1 {
								continue // raw stream: the first byte is delivered as is
							}
							var ne net.Error
							if n != 0 || !errors.As(err, &ne) || !ne.Timeout() {
								return errors.New("expected a timeout")
							}
							if d := time.Since(at); d < 50*time.Millisecond {
								return errors.New("timeout returned immediately: " + d.String())
							}
						}
						step <- struct{}{}
						want := "hello"
						if name == "xhttp" {
							want = "ello"
						}
						_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
						if _, err := io.ReadFull(c, b[:len(want)]); err != nil || string(b[:len(want)]) != want {
							return errors.New("data after timeout: " + string(b[:len(want)]))
						}
						_ = c.SetWriteDeadline(time.Now().Add(time.Second))
						if _, err := c.Write([]byte("x")); err != nil {
							return errors.New("write after an idle deadline: " + err.Error())
						}
						// A deadline set while Read waits must interrupt it.
						_ = c.SetReadDeadline(time.Time{})
						time.AfterFunc(50*time.Millisecond, func() { _ = c.SetReadDeadline(time.Now()) })
						if _, err := c.Read(b); err == nil {
							return errors.New("blocked read was not interrupted")
						}
						// Close must release a waiting Read and not block.
						_ = c.SetReadDeadline(time.Time{})
						time.AfterFunc(50*time.Millisecond, func() { _ = c.Close() })
						if _, err := c.Read(b); err == nil {
							return errors.New("read succeeded after close")
						}
						return c.Close()
					}()
				})})
			}()

			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(raw)
			if err != nil {
				t.Fatal(err)
			}
			pr, pw := io.Pipe()
			defer pw.Close()
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://test/", pr)
			go func() {
				if resp, err := cc.RoundTrip(req); err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
				}
			}()
			go func() {
				_, _ = pw.Write(tc.frame[:1]) // timeouts hit mid-frame
				<-step
				_, _ = pw.Write(tc.frame[1:])
			}()
			select {
			case err := <-result:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(8 * time.Second):
				t.Fatal("stuck")
			}
		})
	}
}
