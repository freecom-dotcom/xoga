// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Derived from github.com/XTLS/Xray-core/proxy/vless/encryption.

// Package vlessenc implements the server side of VLESS Encryption (mlkem768x25519plus),
// wire compatible with Xray-core and mihomo clients.
//
// Differences from upstream:
//   - Conn.Read keeps partially received records, so a read deadline that fires mid-record
//     (xoga peeks at the client's first bytes with short deadlines) never desynchronises the stream.
//   - Conn holds no buffer while idle.
//   - Read and write errors after which the stream cannot continue are sticky.
package vlessenc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"

	"github.com/xmg665/xoga/internal/bufpool"
)

const (
	recordHeaderLen = 5
	aeadOverhead    = 16
	maxWritePayload = 8192
	minRecordLen    = 17
	maxRecordLen    = 16640 // TLS 1.3 max record: 16384 + 256
)

// aeadState is an AEAD with the implicit incrementing nonce used by the protocol. The 96-bit
// counter cannot wrap in practice, so upstream's rekey at the maximum nonce is not reproduced.
type aeadState struct {
	cipher.AEAD
	nonce [12]byte
}

var maxNonce = bytes.Repeat([]byte{255}, 12)

func newAEAD(ctx, key []byte, useAES bool) *aeadState {
	var k [32]byte
	blake3.DeriveKey(k[:], string(ctx), key)
	var a cipher.AEAD
	if useAES {
		block, _ := aes.NewCipher(k[:])
		a, _ = cipher.NewGCM(block)
	} else {
		a, _ = chacha20poly1305.New(k[:])
	}
	return &aeadState{AEAD: a}
}

func (a *aeadState) next() []byte {
	for i := len(a.nonce) - 1; i >= 0; i-- {
		a.nonce[i]++
		if a.nonce[i] != 0 {
			break
		}
	}
	return a.nonce[:]
}

func (a *aeadState) seal(dst, plaintext, ad []byte) []byte {
	return a.AEAD.Seal(dst, a.next(), plaintext, ad)
}

func (a *aeadState) open(dst, ciphertext, ad []byte) ([]byte, error) {
	return a.AEAD.Open(dst, a.next(), ciphertext, ad)
}

func newCTR(key, iv []byte) cipher.Stream {
	var k [32]byte
	blake3.DeriveKey(k[:], "VLESS", key)
	block, _ := aes.NewCipher(k[:])
	return cipher.NewCTR(block, iv)
}

func encodeLength(l int) []byte { return []byte{byte(l >> 8), byte(l)} }

func decodeLength(b []byte) int { return int(b[0])<<8 | int(b[1]) }

func encodeHeader(h []byte, l int) {
	h[0], h[1], h[2], h[3], h[4] = 23, 3, 3, byte(l>>8), byte(l)
}

// decodeHeader returns the record length even when it is out of range, like upstream, because
// xorConn uses that value to skip record bodies.
func decodeHeader(h []byte) (int, error) {
	l := int(h[3])<<8 | int(h[4])
	if h[0] != 23 || h[1] != 3 || h[2] != 3 {
		l = 0
	}
	if l < minRecordLen || l > maxRecordLen {
		return l, fmt.Errorf("vless encryption: invalid record header %v", h[:recordHeaderLen])
	}
	return l, nil
}

// Conn is an established VLESS Encryption stream. Concurrent Read and Write are allowed;
// concurrent Reads are not.
type Conn struct {
	net.Conn // raw transport, or *xorConn in "random" mode
	useAES   bool

	unitedKey []byte

	wmu      sync.Mutex
	aead     *aeadState
	preWrite []byte
	werr     error

	peer  *aeadState
	hdr   [recordHeaderLen]byte
	hdrN  int
	body  *[]byte // pooled buffer of the record being received or drained
	need  int
	got   int
	input []byte // decrypted bytes not yet returned (points into body)
	rerr  error
}

func (c *Conn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.werr != nil {
		return 0, c.werr
	}
	bp := bufpool.Get(len(c.preWrite) + recordHeaderLen + maxWritePayload + aeadOverhead)
	defer bufpool.Put(bp)
	total := 0
	for total < len(b) {
		chunk := b[total:]
		if len(chunk) > maxWritePayload {
			chunk = chunk[:maxWritePayload]
		}
		pre := copy(*bp, c.preWrite)
		c.preWrite = nil
		rec := (*bp)[pre : pre+recordHeaderLen+len(chunk)+aeadOverhead]
		encodeHeader(rec, len(chunk)+aeadOverhead)
		c.aead.seal(rec[:recordHeaderLen], chunk, rec[:recordHeaderLen])
		if _, err := c.Conn.Write((*bp)[:pre+len(rec)]); err != nil {
			c.werr = err // the peer may have a partial record; nothing valid can follow
			return total, err
		}
		total += len(chunk)
	}
	return total, nil
}

func (c *Conn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if len(c.input) > 0 {
		n := copy(b, c.input)
		c.input = c.input[n:]
		if len(c.input) == 0 {
			c.releaseBody()
		}
		return n, nil
	}
	if c.rerr != nil {
		return 0, c.rerr
	}
	for c.hdrN < recordHeaderLen {
		n, err := c.Conn.Read(c.hdr[c.hdrN:])
		c.hdrN += n
		if err != nil && c.hdrN < recordHeaderLen {
			if err == io.EOF && c.hdrN > 0 {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
	}
	if c.body == nil {
		l, err := decodeHeader(c.hdr[:])
		if err != nil {
			c.rerr = err
			return 0, err
		}
		c.need, c.got = l, 0
		c.body = bufpool.Get(l)
	}
	for c.got < c.need {
		n, err := c.Conn.Read((*c.body)[c.got:c.need])
		c.got += n
		if err != nil && c.got < c.need {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
	}
	sealed := (*c.body)[:c.need]
	plainLen := c.need - aeadOverhead
	dst := sealed[:0]
	if plainLen <= len(b) {
		dst = b[:0]
	}
	c.hdrN = 0
	plain, err := c.peer.open(dst, sealed, c.hdr[:])
	if err != nil {
		c.releaseBody()
		c.rerr = errors.New("vless encryption: record authentication failed")
		return 0, c.rerr
	}
	if plainLen <= len(b) {
		c.releaseBody()
		return plainLen, nil
	}
	n := copy(b, plain)
	c.input = plain[n:]
	return n, nil
}

func (c *Conn) releaseBody() {
	if c.body != nil {
		bufpool.Put(c.body)
		c.body = nil
	}
	c.input = nil
}

// Penetrate ends decryption of the read side for Vision "direct copy": it returns bytes that
// were already decrypted but not read, and the connection on which the peer now sends without
// this layer's record encryption. In "random" mode record headers stay masked, so the returned
// connection still removes that mask.
func (c *Conn) Penetrate() (net.Conn, []byte) {
	rest := append([]byte(nil), c.input...)
	if len(c.input) == 0 && c.hdrN > 0 { // bytes read ahead of the switch are not records of ours
		rest = append(rest, c.hdr[:c.hdrN]...)
		if c.body != nil {
			rest = append(rest, (*c.body)[:c.got]...)
		}
		c.hdrN = 0
	}
	c.releaseBody()
	return c.Conn, rest
}

type closeWriter interface{ CloseWrite() error }

func canCloseWrite(c net.Conn) bool {
	if hc, ok := c.(interface{ CanHalfCloseWrite() bool }); ok {
		return hc.CanHalfCloseWrite()
	}
	_, ok := c.(closeWriter)
	return ok
}

func closeWrite(c net.Conn) error {
	if cw, ok := c.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.New("half-close unsupported")
}

// The connection deliberately has no NetConn/UnwrapTCP method: nothing may bypass encryption.

func (c *Conn) CanHalfCloseWrite() bool { return canCloseWrite(c.Conn) }
func (c *Conn) CloseWrite() error       { return closeWrite(c.Conn) }

// xorConn masks record headers ("random" mode) so the stream has no fixed bytes.
type xorConn struct {
	net.Conn
	ctr, peerCTR cipher.Stream
	outSkip      int
	outHeader    []byte
	inSkip       int
	inHeader     []byte
}

func newXorConn(conn net.Conn, ctr, peerCTR cipher.Stream, outSkip, inSkip int) *xorConn {
	return &xorConn{Conn: conn, ctr: ctr, peerCTR: peerCTR, outSkip: outSkip, inSkip: inSkip,
		outHeader: make([]byte, 0, recordHeaderLen), inHeader: make([]byte, 0, recordHeaderLen)}
}

func (c *xorConn) CanHalfCloseWrite() bool { return canCloseWrite(c.Conn) }
func (c *xorConn) CloseWrite() error       { return closeWrite(c.Conn) }

// Write masks b in place; Conn.Write only passes its own scratch buffer.
func (c *xorConn) Write(b []byte) (int, error) {
	for p := b; len(p) > 0; {
		if len(p) <= c.outSkip {
			c.outSkip -= len(p)
			break
		}
		p = p[c.outSkip:]
		c.outSkip = 0
		need := min(recordHeaderLen-len(c.outHeader), len(p))
		c.outHeader = append(c.outHeader, p[:need]...)
		c.ctr.XORKeyStream(p[:need], p[:need])
		p = p[need:]
		if len(c.outHeader) == recordHeaderLen {
			c.outSkip, _ = decodeHeader(c.outHeader)
			c.outHeader = c.outHeader[:0]
		}
	}
	return c.Conn.Write(b)
}

func (c *xorConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	for p := b[:n]; len(p) > 0; {
		if len(p) <= c.inSkip {
			c.inSkip -= len(p)
			break
		}
		p = p[c.inSkip:]
		c.inSkip = 0
		need := min(recordHeaderLen-len(c.inHeader), len(p))
		c.peerCTR.XORKeyStream(p[:need], p[:need])
		c.inHeader = append(c.inHeader, p[:need]...)
		p = p[need:]
		if len(c.inHeader) == recordHeaderLen {
			c.inSkip, _ = decodeHeader(c.inHeader)
			c.inHeader = c.inHeader[:0]
		}
	}
	return n, err
}
