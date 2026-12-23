package protocol

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"

	"github.com/xmg665/xoga/internal/logger"
)

// Server side of gost-plugin for Shadowsocks: SS streams inside a WebSocket, optionally
// multiplexed with smux (GOST "mws", mihomo `mux: true`).

const (
	gostMuxMaxStreams   = 256
	gostMuxFirstStream  = 15 * time.Second
	gostMuxIdleSession  = 2 * time.Minute
	gostStreamHandshake = 12 * time.Second
)

// peekedConn replays the bytes read while detecting smux. It deliberately does not expose
// NetConn so nothing can bypass the WebSocket framing or the replayed bytes.
type peekedConn struct {
	net.Conn
	pending []byte
}

func (c *peekedConn) Read(p []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// WriteBuffers lets smux write header and payload in one frame (see wsConn.WriteBuffers).
func (c *peekedConn) WriteBuffers(v [][]byte) (int, error) {
	if bw, ok := c.Conn.(interface {
		WriteBuffers([][]byte) (int, error)
	}); ok {
		return bw.WriteBuffers(v)
	}
	return c.Conn.Write(bytes.Join(v, nil))
}

// smuxVersion returns the smux protocol version when b starts with a SYN frame
// (version, cmd=0, length=0), else 0. Shadowsocks streams start with a random salt, so the
// two are told apart with a 2^-31 chance of confusion.
func smuxVersion(b [4]byte) int {
	if (b[0] == 1 || b[0] == 2) && b[1] == 0 && b[2] == 0 && b[3] == 0 {
		return int(b[0])
	}
	return 0
}

// serveSSGost handles one TCP/TLS connection of a gost-plugin node.
func (s *Server) serveSSGost(conn net.Conn) {
	ws, ok := s.upgradeWS(conn, s.spec.SSPluginPath, s.spec.SSObfsHost, false)
	if !ok {
		return
	}
	defer ws.Close()
	var head [4]byte
	if _, err := io.ReadFull(ws, head[:]); err != nil {
		return
	}
	pc := &peekedConn{Conn: ws, pending: head[:]}
	if v := smuxVersion(head); v != 0 {
		s.serveGostMux(pc, v)
		return
	}
	s.dispatchStream(pc)
}

func (s *Server) serveGostMux(conn net.Conn, version int) {
	if s.isBanned(conn) {
		drainProbe(conn)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	cfg := smux.DefaultConfig()
	cfg.Version = version
	cfg.MaxReceiveBuffer = 1 << 20
	// Keep sending NOPs, which GOST clients need to stay connected, but never require them
	// back: mihomo turns its own keepalive off and does not answer ours. Dead peers are found
	// by TCP keepalive and by the per-stream idle timeouts.
	cfg.KeepAliveTimeout = 24 * time.Hour
	sess, err := smux.Server(conn, cfg)
	if err != nil {
		return
	}
	defer sess.Close()

	var active atomic.Int64
	wait := gostMuxFirstStream
	for {
		_ = sess.SetDeadline(time.Now().Add(wait))
		st, err := sess.AcceptStream()
		if err != nil {
			if errors.Is(err, smux.ErrTimeout) && active.Load() > 0 {
				continue
			}
			return
		}
		wait = gostMuxIdleSession
		if active.Load() >= gostMuxMaxStreams {
			_ = st.Close()
			continue
		}
		active.Add(1)
		go func() {
			defer active.Add(-1)
			defer st.Close()
			_ = st.SetDeadline(time.Now().Add(gostStreamHandshake))
			s.dispatchStream(st)
		}()
	}
}

// warnSSPlugin reports panel plugin settings the node cannot honour.
func (s *Server) warnSSPlugin(tlsActive bool) {
	if s.spec.Protocol != "shadowsocks" {
		return
	}
	if s.spec.SSPluginUnsupported != "" && s.ssObfs() == "" {
		logger.Warnf("[node %d] Shadowsocks plugin %q is not supported: serving plain Shadowsocks, plugin clients cannot connect",
			s.cfg.NodeID, s.spec.SSPluginUnsupported)
	}
	if s.ssObfs() == ssObfsGost {
		logger.Infof("[node %d] Shadowsocks plugin: gost-plugin websocket path=%q tls=%v", s.cfg.NodeID, s.spec.SSPluginPath, tlsActive)
		if s.spec.SSPluginTLS && !tlsActive {
			logger.Warnf("[node %d] gost-plugin has tls enabled but no certificate is configured; TLS must be terminated in front of this node", s.cfg.NodeID)
		}
	}
}
