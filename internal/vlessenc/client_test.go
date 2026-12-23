// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Test-only client, derived from github.com/XTLS/Xray-core/proxy/vless/encryption/client.go.

package vlessenc

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"time"
)

type testClient struct {
	keys   []relayKey // only public parts are used
	mode   int
	zero   bool // 0-RTT allowed
	useAES bool

	mu     sync.Mutex
	expire time.Time
	pfsKey []byte
	ticket []byte
}

// clientConn finishes the parts of the client handshake that upstream defers to the first Read.
type clientConn struct {
	*Conn
	first     func() error // runs once before the first Read
	usedZero  bool
	helloWire []byte
}

func (c *clientConn) Read(b []byte) (int, error) {
	if c.first != nil {
		if err := c.first(); err != nil {
			return 0, err
		}
		c.first = nil
	}
	return c.Conn.Read(b)
}

func (t *testClient) handshake(conn net.Conn) (*clientConn, error) {
	iv := make([]byte, 16)
	_, _ = rand.Read(iv)
	hello := append([]byte(nil), iv...)
	var nfsKey []byte
	var last cipher.Stream
	for i := range t.keys {
		k := &t.keys[i]
		var relay []byte
		if k.mlkem != nil {
			nfsKey, relay = k.mlkem.EncapsulationKey().Encapsulate()
		} else {
			priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
			relay = priv.PublicKey().Bytes()
			nfsKey, _ = priv.ECDH(k.x25519.PublicKey())
		}
		if t.mode != modeNative {
			newCTR(k.public, iv).XORKeyStream(relay, relay)
		}
		if last != nil {
			last.XORKeyStream(relay, relay[:32])
		}
		hello = append(hello, relay...)
		if i < len(t.keys)-1 {
			last = newCTR(nfsKey, iv)
			h := make([]byte, 32)
			last.XORKeyStream(h, t.keys[i+1].hash[:])
			hello = append(hello, h...)
		}
	}
	nfs := newAEAD(iv, nfsKey, t.useAES)

	t.mu.Lock()
	resume := t.zero && time.Now().Before(t.expire)
	pfs, ticket := t.pfsKey, t.ticket
	t.mu.Unlock()
	if resume {
		hello = nfs.seal(hello, encodeLength(32), nil)
		hello = nfs.seal(hello, ticket, nil)
		c := &Conn{Conn: conn, useAES: t.useAES, unitedKey: joinKeys(pfs, nfsKey), preWrite: hello}
		c.aead = newAEAD(hello[len(hello)-32:], c.unitedKey, t.useAES)
		var x *xorConn
		if t.mode == modeRandom {
			x = newXorConn(conn, newCTR(c.unitedKey, iv), nil, len(hello), 0)
			c.Conn = x
		}
		cc := &clientConn{Conn: c, usedZero: true, helloWire: append([]byte(nil), hello...)}
		cc.first = func() error {
			random := make([]byte, 16)
			if _, err := io.ReadFull(conn, random); err != nil {
				return err
			}
			c.peer = newAEAD(random, c.unitedKey, t.useAES)
			if x != nil {
				x.peerCTR = newCTR(c.unitedKey, random)
			}
			return nil
		}
		return cc, nil
	}

	dk, _ := mlkem.GenerateKey768()
	xk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pub := joinKeys(dk.EncapsulationKey().Bytes(), xk.PublicKey().Bytes())
	hello = nfs.seal(hello, encodeLength(len(pub)+16), nil)
	hello = nfs.seal(hello, pub, nil)
	hello = nfs.seal(hello, encodeLength(200), nil)
	hello = nfs.seal(hello, make([]byte, 200-16), nil)
	if _, err := conn.Write(hello[:len(hello)-100]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(hello[len(hello)-100:]); err != nil {
		return nil, err
	}
	ans := make([]byte, 1088+32+16)
	if _, err := io.ReadFull(conn, ans); err != nil {
		return nil, err
	}
	if _, err := nfs.AEAD.Open(ans[:0], maxNonce, ans, nil); err != nil {
		return nil, err
	}
	kem, err := dk.Decapsulate(ans[:1088])
	if err != nil {
		return nil, err
	}
	peer, _ := ecdh.X25519().NewPublicKey(ans[1088:1120])
	ek, _ := xk.ECDH(peer)
	pfs = joinKeys(kem, ek)
	c := &Conn{Conn: conn, useAES: t.useAES, unitedKey: joinKeys(pfs, nfsKey)}
	c.aead = newAEAD(pub, c.unitedKey, t.useAES)
	c.peer = newAEAD(ans[:1120], c.unitedKey, t.useAES)
	et := make([]byte, 32)
	if _, err := io.ReadFull(conn, et); err != nil {
		return nil, err
	}
	tk, err := c.peer.open(nil, et, nil)
	if err != nil {
		return nil, err
	}
	if s := decodeLength(tk); t.zero && s > 0 {
		t.mu.Lock()
		t.expire, t.pfsKey, t.ticket = time.Now().Add(time.Duration(s)*time.Second), pfs, tk
		t.mu.Unlock()
	}
	el := make([]byte, 18)
	if _, err := io.ReadFull(conn, el); err != nil {
		return nil, err
	}
	if _, err := c.peer.open(el[:0], el, nil); err != nil {
		return nil, err
	}
	pad := make([]byte, decodeLength(el))
	if _, err := io.ReadFull(conn, pad); err != nil {
		return nil, err
	}
	if _, err := c.peer.open(pad[:0], pad, nil); err != nil {
		return nil, err
	}
	if t.mode == modeRandom {
		c.Conn = newXorConn(conn, newCTR(c.unitedKey, iv), newCTR(c.unitedKey, tk), 0, 0)
	}
	return &clientConn{Conn: c}, nil
}
