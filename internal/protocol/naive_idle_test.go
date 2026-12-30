package protocol

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
	"golang.org/x/net/http2"
)

func processCPU(t *testing.T) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Skip(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// A client that stays silent past a read deadline (here the first-payload peek) while the
// download goes on must neither spin the upload loop nor lose what it uploads afterwards.
func TestNaiveH2DownloadOnlyPastReadDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	uploaded := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		stop := make(chan struct{})
		go func() {
			defer close(stop)
			b := make([]byte, 5)
			if _, err := io.ReadFull(c, b); err == nil {
				uploaded <- string(b)
			}
		}()
		for {
			if _, err := c.Write([]byte("tick")); err != nil {
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(30 * time.Millisecond):
			}
		}
	}()

	c := dialNaiveH2(t, ln.Addr().String(), 200*time.Millisecond)
	go func() { _, _ = io.Copy(io.Discard, c) }()

	time.Sleep(500 * time.Millisecond)
	before := processCPU(t)
	time.Sleep(2 * time.Second)
	used := processCPU(t) - before
	t.Logf("CPU used in 2s of idle upload: %v", used)
	if used > 400*time.Millisecond {
		t.Errorf("upload loop is spinning: %v CPU in 2s", used)
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatalf("upload after idle: %v", err)
	}
	select {
	case got := <-uploaded:
		if got != "hello" {
			t.Fatalf("uploaded %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upload after idle was lost")
	}
}

// dialNaiveH2 starts a naive server and opens a tunnel to target. peek shortens the client-side
// waits; the TCP relay itself always uses conn_idle_sec, whose smallest accepted value is 15s.
func dialNaiveH2(t *testing.T, target string, peek time.Duration) *naiveClientConn {
	t.Helper()
	cfg := config.Default()
	cfg.CertMode = "self"
	cfg.ConnIdleSec = 15
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 7, UUIDOrPass: "naive-pass", RemainBytes: -1}})
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{Protocol: "naive", ListenIP: "127.0.0.1", ServerPort: port, ServerName: "localhost", TLSMode: 1}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("naive", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	srv.testIdleOverride = peek
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)

	tc, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tc.Close() })
	cc, err := (&http2.Transport{}).NewClientConn(tc)
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodConnect, "https://"+target, pr)
	req.Host = target
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("user:naive-pass")))
	req.Header.Set("Padding", naivePaddingHeader())
	resp, err := cc.RoundTrip(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("connect: %v %v", resp, err)
	}
	c := &naiveClientConn{r: resp.Body, w: pw}
	return c
}

// An upload that outlives the idle timeout while the target answers nothing must stay open.
func TestNaiveH2UploadOnlyPastIdleTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("hi")) // arms the write deadline once
		if _, err := io.ReadFull(c, make([]byte, 40)); err == nil {
			_, _ = c.Write([]byte("done"))
		}
	}()
	c := dialNaiveH2(t, ln.Addr().String(), 0)
	b := make([]byte, 6)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ { // 18s, past the 15s idle timeout
		if _, err := c.Write([]byte("u")); err != nil {
			t.Fatalf("upload cut after %d chunks: %v", i, err)
		}
		time.Sleep(450 * time.Millisecond)
	}
	if _, err := io.ReadFull(c, b[:4]); err != nil || string(b[:4]) != "done" {
		t.Fatalf("reply after upload: %q %v", b[:4], err)
	}
}
