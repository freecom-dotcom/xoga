package protocol

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"

	"golang.org/x/net/http2"
)

func TestSplitConnectTargetPortZero(t *testing.T) {
	for target, want := range map[string]bool{
		uotMagicV2 + ":0":     true,
		uotMagicLegacy + ":0": true,
		"example.com:0":       false,
		"127.0.0.1:0":         false,
		"example.com:-1":      false,
		"example.com:65536":   false,
		"example.com:443":     true,
		"[2001:db8::1]:443":   true,
	} {
		if _, _, ok := splitConnectTarget(target); ok != want {
			t.Errorf("splitConnectTarget(%q) ok = %v, want %v", target, ok, want)
		}
	}
}

// UDP over TCP through a naive CONNECT stream, as sing-box and mihomo send it.
func TestNaiveH2UoT(t *testing.T) {
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = uc.WriteToUDP(buf[:n], from)
		}
	}()
	echo := uc.LocalAddr().(*net.UDPAddr)
	port, _ := startNaiveTestServer(t)

	for name, magic := range map[string]string{"v1": uotMagicLegacy, "v2": uotMagicV2} {
		t.Run(name, func(t *testing.T) {
			tc, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
			if err != nil {
				t.Fatal(err)
			}
			defer tc.Close()
			cc, err := (&http2.Transport{}).NewClientConn(tc)
			if err != nil {
				t.Fatal(err)
			}
			pr, pw := io.Pipe()
			defer pw.Close()
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodConnect, "https://"+magic+":0", pr)
			req.Host = magic + ":0"
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("user:naive-pass")))
			req.Header.Set("Padding", naivePaddingHeader())
			resp, err := cc.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
			c := &naiveClientConn{r: resp.Body, w: pw}

			var out []byte
			if magic == uotMagicV2 {
				out = append(out, 1, 1) // connected mode, SOCKS5 IPv4 address
				out = append(out, echo.IP.To4()...)
				out = binary.BigEndian.AppendUint16(out, uint16(echo.Port))
			}
			for i := 0; i < 12; i++ { // crosses the 8 padded frames
				msg := []byte("uot-" + strconv.Itoa(i))
				hdr := 0
				if magic == uotMagicLegacy {
					out = append(out, 0) // UoT address family: IPv4
					out = append(out, echo.IP.To4()...)
					out = binary.BigEndian.AppendUint16(out, uint16(echo.Port))
					hdr = 7
				}
				out = binary.BigEndian.AppendUint16(out, uint16(len(msg)))
				out = append(out, msg...)
				if _, err := c.Write(out); err != nil {
					t.Fatal(err)
				}
				out = out[:0]
				got := make([]byte, hdr+2+len(msg))
				if _, err := io.ReadFull(c, got); err != nil || string(got[hdr+2:]) != string(msg) {
					t.Fatalf("round %d: %q %v", i, got, err)
				}
			}
		})
	}
}
