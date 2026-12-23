package protocol

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xtaci/smux"
	"golang.org/x/net/websocket"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

func startGostNode(t *testing.T, cipherName, serverKey, cred string) int {
	t.Helper()
	cfg := config.Default()
	cfg.ForceCloseSSL = true
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: cred}})
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{Protocol: "shadowsocks", Cipher: cipherName, ServerKey: serverKey, ListenIP: "127.0.0.1", ServerPort: port,
		SSObfs: "gost_plugin", SSPluginPath: "/api/stream"}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForCipher("shadowsocks", cipherName, users), acl.NewEngine(true, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return port
}

func dialGostWS(port int, path string) (*websocket.Conn, error) {
	c, err := websocket.Dial(fmt.Sprintf("ws://127.0.0.1:%d%s", port, path), "", "http://127.0.0.1/")
	if err == nil {
		c.PayloadType = websocket.BinaryFrame
	}
	return c, err
}

// ssEcho runs one classic AEAD Shadowsocks request for target over c and checks the echo.
func ssEcho(c net.Conn, pass string, target *net.TCPAddr, msg []byte) error {
	cs, err := parseSSCipher("aes-128-gcm")
	if err != nil {
		return err
	}
	key := evpBytesToKey(pass, cs.keySize)
	aead := func(salt []byte) (cipher.AEAD, error) {
		var sk [32]byte
		deriveSSSubkey(cs, key, salt, sk[:cs.keySize])
		return cs.makeAEAD(sk[:cs.keySize])
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	salt := make([]byte, cs.saltSize)
	_, _ = rand.Read(salt)
	enc, err := aead(salt)
	if err != nil {
		return err
	}
	pl := append([]byte{1}, target.IP.To4()...)
	pl = append(pl, byte(target.Port>>8), byte(target.Port))
	pl = append(pl, msg...)
	n0, n1 := make([]byte, 12), make([]byte, 12)
	n1[0] = 1
	out := append([]byte(nil), salt...)
	out = enc.Seal(out, n0, []byte{byte(len(pl) >> 8), byte(len(pl))}, nil)
	out = enc.Seal(out, n1, pl, nil)
	if _, err := c.Write(out); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, salt); err != nil {
		return fmt.Errorf("read salt: %w", err)
	}
	dec, err := aead(salt)
	if err != nil {
		return err
	}
	var got []byte
	nonce := make([]byte, 12)
	for len(got) < len(msg) {
		l := make([]byte, 18)
		if _, err := io.ReadFull(c, l); err != nil {
			return err
		}
		lp, err := dec.Open(nil, nonce, l, nil)
		if err != nil {
			return err
		}
		nonce[0]++
		b := make([]byte, int(lp[0])<<8+int(lp[1])+16)
		if _, err := io.ReadFull(c, b); err != nil {
			return err
		}
		p, err := dec.Open(nil, nonce, b, nil)
		if err != nil {
			return err
		}
		nonce[0]++
		got = append(got, p...)
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("echo mismatch: %q", got)
	}
	return nil
}

func startTCPEcho(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

func TestGostPluginPlainAndMux(t *testing.T) {
	const pass = "gost-pass"
	port := startGostNode(t, "aes-128-gcm", "", pass)
	echo := startTCPEcho(t)

	t.Run("wrong path", func(t *testing.T) {
		if c, err := dialGostWS(port, "/other"); err == nil {
			c.Close()
			t.Fatal("wrong path must be rejected")
		}
	})
	t.Run("plain", func(t *testing.T) {
		c, err := dialGostWS(port, "/api/stream")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := ssEcho(c, pass, echo, []byte("hello")); err != nil {
			t.Fatal(err)
		}
	})
	for _, ver := range []int{1, 2} {
		t.Run(fmt.Sprintf("smux v%d", ver), func(t *testing.T) {
			c, err := dialGostWS(port, "/api/stream")
			if err != nil {
				t.Fatal(err)
			}
			cfg := smux.DefaultConfig()
			cfg.Version = ver
			sess, err := smux.Client(c, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			errs := make(chan error, 20)
			for i := range 20 {
				go func() {
					st, err := sess.OpenStream()
					if err != nil {
						errs <- err
						return
					}
					defer st.Close()
					errs <- ssEcho(st, pass, echo, bytes.Repeat([]byte{byte(i)}, 1+i*800))
				}()
			}
			for range 20 {
				if err := <-errs; err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	t.Run("wrong password", func(t *testing.T) {
		c, err := dialGostWS(port, "/api/stream")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		go func() { time.Sleep(700 * time.Millisecond); c.Close() }()
		if err := ssEcho(c, "nope", echo, []byte("x")); err == nil {
			t.Fatal("wrong password must fail")
		}
	})
}

// TestGostPluginMihomo runs a real mihomo client: MIHOMO_BIN=/path/to/mihomo.
func TestGostPluginMihomo(t *testing.T) {
	bin := os.Getenv("MIHOMO_BIN")
	if bin == "" {
		t.Skip("MIHOMO_BIN not set")
	}
	k := func() string { b := make([]byte, 16); _, _ = rand.Read(b); return base64.StdEncoding.EncodeToString(b) }
	srvKey, usrKey := k(), k()
	body := make([]byte, 8<<20)
	_, _ = rand.Read(body)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			n, _ := io.Copy(io.Discard, r.Body)
			_, _ = w.Write([]byte(strconv.FormatInt(n, 10)))
			return
		}
		if r.URL.Path == "/slow" { // longer than smux's 30s keepalive timeout
			time.Sleep(40 * time.Second)
			_, _ = w.Write([]byte("late"))
			return
		}
		_, _ = w.Write(body)
	}))
	defer web.Close()
	for _, mux := range []bool{true, false} {
		t.Run(fmt.Sprintf("mux=%v", mux), func(t *testing.T) {
			t.Parallel()
			port, local := startGostNode(t, "2022-blake3-aes-128-gcm", srvKey, usrKey), freeTCPPort(t)
			dir := t.TempDir()
			conf, _ := json.Marshal(map[string]any{"mixed-port": local, "mode": "global", "log-level": "warning", "ipv6": false,
				"proxies": []any{map[string]any{"name": "p", "type": "ss", "server": "127.0.0.1", "port": port,
					"cipher": "2022-blake3-aes-128-gcm", "password": srvKey + ":" + usrKey, "udp": true, "plugin": "gost-plugin",
					"plugin-opts": map[string]any{"mode": "websocket", "host": "h.example.com", "path": "/api/stream", "mux": mux}}},
				"proxy-groups": []any{map[string]any{"name": "GLOBAL", "type": "select", "proxies": []string{"p"}}}})
			f := filepath.Join(dir, "c.yaml")
			_ = os.WriteFile(f, conf, 0o600)
			cmd := exec.Command(bin, "-d", dir, "-f", f)
			var logs strings.Builder
			cmd.Stdout, cmd.Stderr = &logs, &logs
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				if t.Failed() {
					t.Log(logs.String())
				}
			}()
			pu, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", local))
			for i := 0; i < 50; i++ {
				if c, err := net.Dial("tcp", pu.Host); err == nil {
					c.Close()
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 60 * time.Second}
			get := func(path string) []byte {
				resp, err := cli.Get(web.URL + path)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			if !bytes.Equal(get("/"), body) {
				t.Fatal("download mismatch")
			}
			resp, err := cli.Post(web.URL, "application/octet-stream", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) != strconv.Itoa(len(body)) {
				t.Fatalf("upload got %q", b)
			}
			if string(get("/slow")) != "late" {
				t.Fatal("idle stream broken")
			}
		})
	}
}

func TestSSObfsNoneIgnoresPanelPlugin(t *testing.T) {
	s := &Server{spec: &panel.NodeSpec{Protocol: "shadowsocks", SSObfs: "gost_plugin"}, cfg: &config.Config{}}
	if s.ssObfs() != ssObfsGost {
		t.Fatal("panel plugin must apply by default")
	}
	s.cfg.SSObfs = "none"
	if v := s.ssObfs(); v != "" {
		t.Fatalf("ss_obfs=none must serve plain Shadowsocks, got %q", v)
	}
}
