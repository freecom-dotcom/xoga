package protocol

import (
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// resumeReader gives an HTTP request body the read-deadline semantics of a net.Conn.
//
// http.ResponseController.SetReadDeadline is one-shot: once it fires, net/http and x/net/http2
// fail every later body read at once with the same timeout. The relay loops treat a timeout as
// "still active, try again", so a download-only stream would spin a CPU core and lose whatever
// the client uploads afterwards. Here a deadline only ends the current wait; the read in
// progress keeps going and its data is handed to the next Read, so framing decoded inside
// `read` never loses partial progress either.
type resumeReader struct {
	read func([]byte) (int, error) // runs only on the pump goroutine
	stop func()                    // unblocks a pending read

	start     sync.Once
	closeOnce sync.Once
	closed    chan struct{}
	want      chan struct{}
	got       chan resumeResult

	rmu     sync.Mutex
	waiting bool
	rest    []byte
	err     error

	dmu     sync.Mutex
	timer   *time.Timer
	expired chan struct{}
}

type resumeResult struct {
	b   []byte
	err error
}

func newResumeReader(read func([]byte) (int, error), stop func()) *resumeReader {
	return &resumeReader{
		read:    read,
		stop:    stop,
		closed:  make(chan struct{}),
		want:    make(chan struct{}, 1),
		got:     make(chan resumeResult, 1),
		expired: make(chan struct{}),
	}
}

func (r *resumeReader) pump() {
	buf := make([]byte, 16<<10)
	for {
		select {
		case <-r.want:
		case <-r.closed:
			return
		}
		n, err := r.read(buf)
		r.got <- resumeResult{buf[:n], err} // never blocks: one result per request
		if err != nil {
			return
		}
	}
}

func (r *resumeReader) Read(b []byte) (int, error) {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	if len(b) == 0 {
		return 0, nil
	}
	for {
		expired := r.expiredChan()
		select {
		case <-r.closed:
			return 0, net.ErrClosed
		case <-expired:
			return 0, os.ErrDeadlineExceeded
		default:
		}
		if len(r.rest) > 0 {
			n := copy(b, r.rest)
			r.rest = r.rest[n:]
			return n, nil
		}
		if r.err != nil {
			return 0, r.err
		}
		r.start.Do(func() { go r.pump() })
		if !r.waiting {
			r.waiting = true
			r.want <- struct{}{}
		}
		select {
		case res := <-r.got:
			r.waiting = false
			r.rest, r.err = res.b, res.err
		case <-expired:
			return 0, os.ErrDeadlineExceeded
		case <-r.closed:
			return 0, net.ErrClosed
		}
	}
}

func (r *resumeReader) expiredChan() chan struct{} {
	r.dmu.Lock()
	defer r.dmu.Unlock()
	return r.expired
}

// SetReadDeadline also applies to a Read that is already waiting.
func (r *resumeReader) SetReadDeadline(t time.Time) error {
	r.dmu.Lock()
	defer r.dmu.Unlock()
	if r.timer != nil && !r.timer.Stop() {
		<-r.expired // the timer fired: wait until it has closed the channel
	}
	r.timer = nil
	fired := false
	select {
	case <-r.expired:
		fired = true
	default:
	}
	if t.IsZero() || time.Until(t) > 0 {
		if fired {
			r.expired = make(chan struct{})
		}
		if !t.IsZero() {
			ch := r.expired
			r.timer = time.AfterFunc(time.Until(t), func() { close(ch) })
		}
		return nil
	}
	if !fired {
		close(r.expired)
	}
	return nil
}

func (r *resumeReader) Close() error {
	r.closeOnce.Do(func() {
		close(r.closed)
		_ = r.SetReadDeadline(time.Time{}) // release the timer
		r.stop()
	})
	return nil
}

// abortBody ends a request body read that may still be blocked on another goroutine. The
// deadline comes first because net/http's HTTP/1.1 body.Close waits for a pending Read.
func abortBody(rc *http.ResponseController, body io.Closer) {
	_ = rc.SetReadDeadline(time.Unix(1, 0))
	_ = body.Close()
}

// writeDeadline gives an HTTP response stream the write-deadline semantics of a net.Conn.
//
// On HTTP/2 the deadline is a timer that resets the whole stream when it fires, even if nothing
// is being written, so an upload whose peer stays silent past the idle timeout would be cut.
// Here the timer is armed only while a Write is in progress.
type writeDeadline struct {
	rc      *http.ResponseController
	mu      sync.Mutex
	at      time.Time
	writing bool
}

func (d *writeDeadline) set(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.at = t
	if d.writing || (!t.IsZero() && !t.After(time.Now())) {
		return d.rc.SetWriteDeadline(t)
	}
	return nil
}

func (d *writeDeadline) begin() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writing = true
	if !d.at.IsZero() {
		_ = d.rc.SetWriteDeadline(d.at)
	}
}

func (d *writeDeadline) end() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writing = false
	if !d.at.IsZero() {
		_ = d.rc.SetWriteDeadline(time.Time{})
	}
}
