package transport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"
)

// Clients whose ClientHello has no X25519MLKEM768 share (iOS, Safari, older Chrome/Firefox
// fingerprints) and clients with a wrong clock must be authenticated, not sent to the dest.
func TestRealityAcceptsOlderFingerprintsAndSkewedClocks(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"dest.test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	dest, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dest.Close() })
	go func() {
		for {
			c, err := dest.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := BuildRealityListener(raw, RealityOptions{Dest: dest.Addr().String(), PrivateKey: base64.RawURLEncoding.EncodeToString(priv.Bytes()), ShortIDs: []string{"0123abcd"}, ServerNames: []string{"dest.test"}})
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
	for _, tc := range []struct {
		name string
		fp   utls.ClientHelloID
		skew time.Duration
	}{
		{"chrome133", utls.HelloChrome_133, 0}, {"chrome120", utls.HelloChrome_120, 0}, {"ios14", utls.HelloIOS_14, 0},
		{"safari16", utls.HelloSafari_16_0, 0}, {"firefox120", utls.HelloFirefox_120, 0},
		{"clock-21min-behind", utls.HelloChrome_120, -21 * time.Minute}, {"clock-1day-ahead", utls.HelloIOS_14, 24 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, err := net.Dial("tcp", raw.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			u := utls.UClient(c, &utls.Config{ServerName: "dest.test", InsecureSkipVerify: true, SessionTicketsDisabled: true}, tc.fp)
			if err := u.BuildHandshakeState(); err != nil {
				t.Fatal(err)
			}
			h := u.HandshakeState.Hello
			h.SessionId = make([]byte, 32)
			copy(h.Raw[39:], h.SessionId)
			binary.BigEndian.PutUint32(h.SessionId[4:], uint32(time.Now().Add(tc.skew).Unix()))
			sid, _ := hex.DecodeString("0123abcd")
			copy(h.SessionId[8:], sid)
			ks := u.HandshakeState.State13.KeyShareKeys
			e := ks.Ecdhe
			if e == nil {
				e = ks.MlkemEcdhe
			}
			key, err := e.ECDH(priv.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadFull(hkdf.New(sha256.New, key, h.Random[:20], []byte("REALITY")), key)
			b, _ := aes.NewCipher(key)
			a, _ := cipher.NewGCM(b)
			a.Seal(h.SessionId[:0], h.Random[20:], h.SessionId[:16], h.Raw)
			copy(h.Raw[39:], h.SessionId)
			if err := u.Handshake(); err != nil {
				t.Fatalf("handshake: %v", err)
			}
			// The dest swallows data; only an authenticated session reaches the echo handler.
			if _, err := u.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 4)
			if _, err := io.ReadFull(u, got); err != nil || string(got) != "ping" {
				t.Fatalf("client was treated as a stranger: %q %v", got, err)
			}
		})
	}
}
