// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Derived from github.com/XTLS/Xray-core/proxy/vless/encryption.

package vlessenc

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"lukechampine.com/blake3"
)

// Method is the only key exchange defined so far.
const Method = "mlkem768x25519plus"

const (
	modeNative = iota
	modeXorPub
	modeRandom
)

// ErrExpiredTicket is returned for a 0-RTT request whose ticket is unknown (expired, or issued
// before a restart). The client has already been told to do a new handshake; the caller should
// keep the connection open until the client closes it, because closing with unread data would
// reset the connection and could discard that answer.
var ErrExpiredTicket = errors.New("vless encryption: expired ticket")

// ErrReplay is returned when a 0-RTT request is seen twice.
var ErrReplay = errors.New("vless encryption: replay detected")

type session struct {
	pfsKey  []byte
	expires time.Time

	mu   sync.Mutex
	seen map[[32]byte]struct{}
}

// firstUse records nfsKey and reports whether it is new.
func (s *session) firstUse(nfsKey [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.seen[nfsKey]; dup {
		return false
	}
	if s.seen == nil {
		s.seen = make(map[[32]byte]struct{})
	}
	s.seen[nfsKey] = struct{}{}
	return true
}

type relayKey struct {
	x25519 *ecdh.PrivateKey
	mlkem  *mlkem.DecapsulationKey768
	public []byte
	hash   [32]byte
}

func (k *relayKey) size() int {
	if k.mlkem != nil {
		return mlkem.CiphertextSize768
	}
	return 32
}

// Server accepts VLESS Encryption handshakes.
type Server struct {
	keys        []relayKey
	relaysLen   int
	mode        int
	secondsFrom int64
	secondsTo   int64
	paddingLens [][3]int
	paddingGaps [][3]int

	mu       sync.RWMutex
	sessions map[[16]byte]*session

	closeOnce sync.Once
	done      chan struct{}
}

// Enabled reports whether a panel "decryption" value turns the feature on.
func Enabled(decryption string) bool {
	d := strings.TrimSpace(decryption)
	return d != "" && !strings.EqualFold(d, "none")
}

// NewServer parses an Xray "decryption" string:
//
//	mlkem768x25519plus.<native|xorpub|random>.<600s|300-600s|0s>[.padding...].<key>[.<key>...]
func NewServer(decryption string) (*Server, error) {
	parts := strings.Split(strings.TrimSpace(decryption), ".")
	if len(parts) < 4 || parts[0] != Method {
		// Never echo the value: it contains the private key.
		return nil, errors.New("vless encryption: unsupported decryption setting")
	}
	s := &Server{sessions: make(map[[16]byte]*session), done: make(chan struct{})}
	switch parts[1] {
	case "native":
		s.mode = modeNative
	case "xorpub":
		s.mode = modeXorPub
	case "random":
		s.mode = modeRandom
	default:
		return nil, fmt.Errorf("vless encryption: unsupported mode %q", parts[1])
	}
	from, to, isRange := strings.Cut(strings.TrimSuffix(parts[2], "s"), "-")
	var err error
	if s.secondsFrom, err = strconv.ParseInt(from, 10, 64); err == nil && isRange {
		s.secondsTo, err = strconv.ParseInt(to, 10, 64)
	}
	// The lifetime travels in 16 bits.
	if err != nil || s.secondsFrom < 0 || s.secondsFrom > 65535 || s.secondsTo < 0 || s.secondsTo > 65535 ||
		(isRange && s.secondsTo < s.secondsFrom) {
		return nil, fmt.Errorf("vless encryption: invalid ticket lifetime %q", parts[2])
	}
	rest := parts[3:]
	var padding []string
	for len(rest) > 0 && len(rest[0]) < 20 {
		padding = append(padding, rest[0])
		rest = rest[1:]
	}
	if s.paddingLens, s.paddingGaps, err = parsePadding(padding); err != nil {
		return nil, err
	}
	if len(rest) == 0 {
		return nil, errors.New("vless encryption: missing private key")
	}
	for i, r := range rest {
		k, err := parseKey(r)
		if err != nil {
			return nil, fmt.Errorf("vless encryption: invalid private key #%d", i+1)
		}
		s.keys = append(s.keys, k)
		s.relaysLen += k.size() + 32
	}
	s.relaysLen -= 32 // the last relay is not followed by a hash
	if s.secondsFrom > 0 || s.secondsTo > 0 {
		go s.expireLoop()
	}
	return s, nil
}

func parseKey(v string) (k relayKey, err error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(v, "="))
	if err != nil {
		return k, err
	}
	switch len(raw) {
	case 32:
		if k.x25519, err = ecdh.X25519().NewPrivateKey(raw); err != nil {
			return k, err
		}
		k.public = k.x25519.PublicKey().Bytes()
	case mlkem.SeedSize:
		if k.mlkem, err = mlkem.NewDecapsulationKey768(raw); err != nil {
			return k, err
		}
		k.public = k.mlkem.EncapsulationKey().Bytes()
	default:
		return k, errors.New("unexpected key length")
	}
	k.hash = blake3.Sum256(k.public)
	return k, nil
}

func parsePadding(items []string) (lens, gaps [][3]int, err error) {
	maxLen := 0
	for i, item := range items {
		x := strings.Split(item, "-")
		if len(x) != 3 {
			return nil, nil, fmt.Errorf("vless encryption: invalid padding %q", item)
		}
		var y [3]int
		for j := range y {
			if y[j], err = strconv.Atoi(x[j]); err != nil || y[j] < 0 {
				return nil, nil, fmt.Errorf("vless encryption: invalid padding %q", item)
			}
		}
		if i == 0 && (y[0] < 100 || y[1] < 18+17 || y[2] < 18+17) {
			return nil, nil, errors.New("vless encryption: first padding length must not be smaller than 35")
		}
		if i%2 == 0 {
			lens = append(lens, y)
			maxLen += max(y[1], y[2])
		} else {
			gaps = append(gaps, y)
		}
	}
	if maxLen > 18+65535 {
		return nil, nil, errors.New("vless encryption: total padding length must not be larger than 65553")
	}
	return lens, gaps, nil
}

// randBetween returns a value in [from, to), or from when the range is empty.
func randBetween(from, to int64) int64 {
	if from > to {
		from, to = to, from
	}
	if from == to {
		return from
	}
	return from + mrand.Int64N(to-from)
}

func createPadding(lens, gaps [][3]int) (total int, outLens []int, outGaps []time.Duration) {
	if len(lens) == 0 {
		lens = [][3]int{{100, 111, 1111}, {50, 0, 3333}}
		gaps = [][3]int{{75, 0, 111}}
	}
	pick := func(y [3]int) int {
		if int64(y[0]) >= randBetween(0, 100) {
			return int(randBetween(int64(y[1]), int64(y[2])))
		}
		return 0
	}
	for _, y := range lens {
		l := pick(y)
		outLens = append(outLens, l)
		total += l
	}
	for _, y := range gaps {
		outGaps = append(outGaps, time.Duration(pick(y))*time.Millisecond)
	}
	return total, outLens, outGaps
}

// Close stops ticket expiry. Established connections are unaffected.
func (s *Server) Close() {
	s.closeOnce.Do(func() { close(s.done) })
}

func (s *Server) expireLoop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.expire(time.Now())
		}
	}
}

func (s *Server) expire(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ticket, sess := range s.sessions {
		if now.After(sess.expires) {
			delete(s.sessions, ticket)
		}
	}
}

// Handshake runs the server handshake. The caller bounds it with a deadline on conn.
func (s *Server) Handshake(conn net.Conn) (*Conn, error) {
	ivAndRelays := make([]byte, 16+s.relaysLen)
	if _, err := io.ReadFull(conn, ivAndRelays); err != nil {
		return nil, err
	}
	iv := ivAndRelays[:16]
	nfsKey, err := s.openRelays(iv, ivAndRelays[16:])
	if err != nil {
		return nil, err
	}

	encLen := make([]byte, 18)
	if _, err := io.ReadFull(conn, encLen); err != nil {
		return nil, err
	}
	// The client picks the cipher; there is no negotiation field, so try both.
	useAES := true
	nfs := newAEAD(iv, nfsKey, useAES)
	plainLen, err := nfs.open(nil, encLen, nil)
	if err != nil {
		useAES = false
		nfs = newAEAD(iv, nfsKey, useAES)
		if plainLen, err = nfs.open(nil, encLen, nil); err != nil {
			return nil, errors.New("vless encryption: client hello authentication failed")
		}
	}
	length := decodeLength(plainLen)
	if length == 32 {
		return s.resume(conn, nfs, iv, nfsKey, useAES)
	}
	if length < mlkem.EncapsulationKeySize768+32+aeadOverhead {
		return nil, errors.New("vless encryption: client hello too short")
	}
	return s.fullHandshake(conn, nfs, iv, nfsKey, useAES, length)
}

func (s *Server) openRelays(iv, relays []byte) (nfsKey []byte, err error) {
	var last cipher.Stream
	for i := range s.keys {
		k := &s.keys[i]
		size := k.size()
		if last != nil {
			last.XORKeyStream(relays, relays[:32])
		}
		if s.mode != modeNative {
			newCTR(k.public, iv).XORKeyStream(relays, relays[:size])
		}
		if k.mlkem != nil {
			nfsKey, err = k.mlkem.Decapsulate(relays[:size])
		} else {
			if relays[31] > 127 { // otherwise an observer could flip this bit undetected
				return nil, errors.New("vless encryption: malformed X25519 public key")
			}
			var pub *ecdh.PublicKey
			if pub, err = ecdh.X25519().NewPublicKey(relays[:size]); err == nil {
				nfsKey, err = k.x25519.ECDH(pub)
			}
		}
		if err != nil {
			return nil, err
		}
		if i == len(s.keys)-1 {
			break
		}
		relays = relays[size:]
		last = newCTR(nfsKey, iv)
		last.XORKeyStream(relays, relays[:32])
		if !bytes.Equal(relays[:32], s.keys[i+1].hash[:]) {
			return nil, errors.New("vless encryption: unexpected relay hash")
		}
		relays = relays[32:]
	}
	return nfsKey, nil
}

func joinKeys(a, b []byte) []byte {
	return append(append(make([]byte, 0, len(a)+len(b)), a...), b...)
}

// resume handles 0-RTT.
func (s *Server) resume(conn net.Conn, nfs *aeadState, iv, nfsKey []byte, useAES bool) (*Conn, error) {
	encTicket := make([]byte, 32)
	if _, err := io.ReadFull(conn, encTicket); err != nil {
		return nil, err
	}
	ticket, err := nfs.open(nil, encTicket, nil)
	if err != nil {
		return nil, errors.New("vless encryption: ticket authentication failed")
	}
	s.mu.RLock()
	sess := s.sessions[[16]byte(ticket)]
	s.mu.RUnlock()
	if sess == nil {
		// Random bytes that cannot be a record header make the client start over. The length
		// resembles a 1-RTT server hello.
		noise := make([]byte, randBetween(1279, 2279))
		for {
			_, _ = rand.Read(noise)
			if _, err := decodeHeader(noise); err != nil {
				break
			}
		}
		if _, err := conn.Write(noise); err != nil {
			return nil, err
		}
		return nil, ErrExpiredTicket
	}
	if !sess.firstUse([32]byte(nfsKey)) {
		return nil, ErrReplay
	}
	c := &Conn{Conn: conn, useAES: useAES, unitedKey: joinKeys(sess.pfsKey, nfsKey)}
	c.preWrite = make([]byte, 16)
	_, _ = rand.Read(c.preWrite)
	c.aead = newAEAD(c.preWrite, c.unitedKey, useAES)
	c.peer = newAEAD(encTicket, c.unitedKey, useAES)
	if s.mode == modeRandom {
		c.Conn = newXorConn(conn, newCTR(c.unitedKey, c.preWrite), newCTR(c.unitedKey, iv), 16, 0)
	}
	return c, nil
}

func (s *Server) fullHandshake(conn net.Conn, nfs *aeadState, iv, nfsKey []byte, useAES bool, length int) (*Conn, error) {
	hello := make([]byte, length)
	if _, err := io.ReadFull(conn, hello); err != nil {
		return nil, err
	}
	if _, err := nfs.open(hello[:0], hello, nil); err != nil {
		return nil, errors.New("vless encryption: client key authentication failed")
	}
	const ekSize = mlkem.EncapsulationKeySize768
	ek, err := mlkem.NewEncapsulationKey768(hello[:ekSize])
	if err != nil {
		return nil, err
	}
	peerPub, err := ecdh.X25519().NewPublicKey(hello[ekSize : ekSize+32])
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ecdhKey, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	kemKey, kemCiphertext := ek.Encapsulate()
	pfsKey := joinKeys(kemKey, ecdhKey)
	pfsPublic := joinKeys(kemCiphertext, priv.PublicKey().Bytes())

	c := &Conn{Conn: conn, useAES: useAES, unitedKey: joinKeys(pfsKey, nfsKey)}
	c.aead = newAEAD(pfsPublic, c.unitedKey, useAES)
	c.peer = newAEAD(hello[:ekSize+32], c.unitedKey, useAES)

	var ticket [16]byte
	_, _ = rand.Read(ticket[:])
	seconds := s.secondsFrom * randBetween(50, 100) / 100
	if s.secondsTo != 0 {
		seconds = randBetween(s.secondsFrom, s.secondsTo)
	}
	copy(ticket[:], encodeLength(int(seconds)))
	if seconds > 0 {
		// Outlive the client's ticket by a margin for slow handshakes. Round(0) strips the
		// monotonic reading so a suspended VM still expires sessions on time.
		life := time.Duration(max(s.secondsFrom, s.secondsTo))*time.Second + 2*time.Minute
		s.mu.Lock()
		s.sessions[ticket] = &session{pfsKey: pfsKey, expires: time.Now().Round(0).Add(life)}
		s.mu.Unlock()
	}

	const keyLen = mlkem.CiphertextSize768 + 32 + aeadOverhead
	const ticketLen = 16 + aeadOverhead
	padTotal, padLens, padGaps := createPadding(s.paddingLens, s.paddingGaps)
	out := make([]byte, 0, keyLen+ticketLen+padTotal)
	out = nfs.AEAD.Seal(out, maxNonce, pfsPublic, nil)
	out = c.aead.seal(out, ticket[:], nil)
	out = c.aead.seal(out, encodeLength(padTotal-18), nil)
	out = c.aead.seal(out, make([]byte, padTotal-18-aeadOverhead), nil)

	padLens[0] += keyLen + ticketLen
	for i, l := range padLens { // fragmented and delayed to vary the traffic pattern
		if l > 0 {
			if _, err := conn.Write(out[:l]); err != nil {
				return nil, err
			}
			out = out[l:]
		}
		if i < len(padGaps) {
			time.Sleep(padGaps[i])
		}
	}

	// The client may still be sending its own padding.
	encLen := make([]byte, 18)
	if _, err := io.ReadFull(conn, encLen); err != nil {
		return nil, err
	}
	if _, err := nfs.open(encLen[:0], encLen, nil); err != nil {
		return nil, errors.New("vless encryption: padding authentication failed")
	}
	pad := make([]byte, decodeLength(encLen))
	if _, err := io.ReadFull(conn, pad); err != nil {
		return nil, err
	}
	if _, err := nfs.open(pad[:0], pad, nil); err != nil {
		return nil, errors.New("vless encryption: padding authentication failed")
	}
	if s.mode == modeRandom {
		c.Conn = newXorConn(conn, newCTR(c.unitedKey, ticket[:]), newCTR(c.unitedKey, iv), 0, 0)
	}
	return c, nil
}
