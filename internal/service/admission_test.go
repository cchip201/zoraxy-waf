package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/wire"
)

// Backlog 2489.20 fix 2: a request that waits for an inspection slot must not
// hold a decoded payload, the wait queue is bounded, and the body timeout is one
// budget, not two.

type countingBody struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// serveSniff posts p to /sniff/ through body (nil: p itself) and returns the status.
func serveSniff(s *Service, p wire.InspectPayload, body io.Reader) int {
	if body == nil {
		b, _ := json.Marshal(p)
		body = bytes.NewReader(b)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18482/sniff/", body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.IPCHandler().ServeHTTP(rec, req)
	return rec.Code
}

// releaseOnCleanup opens a gate when the test ends, so a failing test cannot
// leave the service closing behind a blocked engine.
func releaseOnCleanup(t *testing.T, gate chan struct{}) (open func()) {
	var once sync.Once
	open = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(open)
	return open
}

func bigPayload() wire.InspectPayload {
	p := payload("POST", "/api/assets", string(bytes.Repeat([]byte("a"), 200<<10)))
	p.BodyIncluded = true
	return p
}

func TestWaitingRequestDoesNotReadOrDecodeItsBody(t *testing.T) {
	fe := &fakeEngine{block: make(chan struct{}), started: make(chan struct{}, 1)}
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return fe, nil }})
	setMode(t, s, config.ModeReport, func(c *config.Config) { c.MaxConcurrent = 1; c.BodyTimeoutMS = 5000 })
	open := releaseOnCleanup(t, fe.block)
	holder := make(chan int, 1)
	go func() { holder <- serveSniff(s, bigPayload(), nil) }()
	<-fe.started

	const waiters = 3
	raw, _ := json.Marshal(bigPayload())
	bodies := make([]*countingBody, waiters)
	done := make(chan int, waiters)
	for i := range bodies {
		bodies[i] = &countingBody{r: bytes.NewReader(raw)}
		go func(b *countingBody) { done <- serveSniff(s, wire.InspectPayload{}, b) }(bodies[i])
	}
	time.Sleep(300 * time.Millisecond)
	for i, b := range bodies {
		if n := b.n.Load(); n != 0 {
			t.Errorf("waiting request %d: %d of %d body bytes were read before a slot was free", i, n, len(raw))
		}
	}
	open()
	if c := <-holder; c != wire.SniffSkip {
		t.Fatalf("slot holder: %d", c)
	}
	for i := 0; i < waiters; i++ {
		if c := <-done; c != wire.SniffSkip {
			t.Fatalf("waiting request finished with %d, want 501 after inspection", c)
		}
	}
	for i, b := range bodies {
		if n := b.n.Load(); n != int64(len(raw)) {
			t.Errorf("waiting request %d read %d of %d bytes once it held a slot", i, n, len(raw))
		}
	}
	if fe.calls.Load() != 1+waiters {
		t.Fatalf("engine calls %d, want %d", fe.calls.Load(), 1+waiters)
	}
}

func TestWaitQueueIsBounded(t *testing.T) {
	fe := &fakeEngine{block: make(chan struct{}), started: make(chan struct{}, 1)}
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return fe, nil }})
	setMode(t, s, config.ModeReport, func(c *config.Config) { c.MaxConcurrent = 1; c.BodyTimeoutMS = 20000 })
	open := releaseOnCleanup(t, fe.block)
	const total = 1 + queueFactor + 6 // one running, a full queue, six too many
	codes := make(chan int, total)
	go func() { codes <- serveSniff(s, bigPayload(), nil) }()
	<-fe.started
	for i := 1; i < total; i++ {
		go func() { codes <- serveSniff(s, bigPayload(), nil) }()
	}
	// The six surplus requests are turned away at once, long before the 20 s
	// body timeout; the queue itself keeps waiting.
	deadline := time.Now().Add(3 * time.Second)
	for s.Stats().Saturated < 6 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st := s.Stats(); st.Saturated != 6 {
		t.Fatalf("saturated %d, want 6 turned away immediately: the wait queue is not bounded (%+v)", st.Saturated, st)
	}
	if got := len(codes); got != 6 {
		t.Fatalf("%d requests answered while the slot is held, want the 6 turned away", got)
	}
	open()
	for i := 0; i < total; i++ {
		select {
		case c := <-codes:
			if c != wire.SniffSkip {
				t.Fatalf("answer %d is %d, want 501", i, c)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of %d requests finished", i, total)
		}
	}
	if fe.calls.Load() != 1+queueFactor {
		t.Fatalf("engine calls %d, want the running one plus the queue (%d)", fe.calls.Load(), 1+queueFactor)
	}
}

// deadlineEngine records the context deadline of every Inspect and holds the
// first call until released.
type deadlineEngine struct {
	fakeEngine
	mu        sync.Mutex
	deadlines []time.Time
	hold      chan struct{}
}

func (e *deadlineEngine) Inspect(ctx context.Context, r *engine.Request, o engine.Options) (engine.Decision, error) {
	dl, _ := ctx.Deadline()
	e.mu.Lock()
	e.deadlines = append(e.deadlines, dl)
	first := len(e.deadlines) == 1
	e.mu.Unlock()
	if first {
		e.started <- struct{}{}
		<-e.hold
	}
	return engine.Decision{}, nil
}

func TestBodyTimeoutIsOneBudgetNotTwo(t *testing.T) {
	de := &deadlineEngine{hold: make(chan struct{})}
	de.started = make(chan struct{}, 1)
	open := releaseOnCleanup(t, de.hold)
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return de, nil }})
	setMode(t, s, config.ModeReport, func(c *config.Config) { c.MaxConcurrent = 1; c.BodyTimeoutMS = 1000 })
	first := make(chan int, 1)
	go func() { first <- serveSniff(s, payload("GET", "/a", ""), nil) }()
	<-de.started
	second := make(chan int, 1)
	arrived := time.Now()
	go func() { second <- serveSniff(s, payload("GET", "/b", ""), nil) }()
	time.Sleep(400 * time.Millisecond) // the second request waits for the slot
	open()
	if c := <-first; c != wire.SniffSkip {
		t.Fatalf("first: %d", c)
	}
	if c := <-second; c != wire.SniffSkip {
		t.Fatalf("second: %d", c)
	}
	de.mu.Lock()
	defer de.mu.Unlock()
	if len(de.deadlines) != 2 {
		t.Fatalf("inspections %d, want 2", len(de.deadlines))
	}
	budget := de.deadlines[1].Sub(arrived)
	if budget > 1000*time.Millisecond+100*time.Millisecond {
		t.Fatalf("a request that waited 400 ms for its slot got an engine deadline %v after its arrival; the 1 s body timeout must cover the wait too", budget)
	}
	if budget < 900*time.Millisecond {
		t.Fatalf("engine deadline %v after arrival is shorter than the 1 s body timeout", budget)
	}
}

func TestRequestThatSpentItsBudgetWaitingIsNotInspected(t *testing.T) {
	de := &deadlineEngine{hold: make(chan struct{})}
	de.started = make(chan struct{}, 1)
	open := releaseOnCleanup(t, de.hold)
	s := newSvc(t, Options{Build: func(config.Config) (engine.Engine, error) { return de, nil }})
	// The global timeout is long, the host's own is short: the host's budget
	// is gone when its slot comes, and the engine must not run.
	setMode(t, s, config.ModeReport, func(c *config.Config) {
		c.MaxConcurrent = 1
		c.BodyTimeoutMS = 5000
		c.Hosts = map[string]config.HostOverride{"shop.example": {Mode: "inherit", BodyTimeoutMS: 150}}
	})
	first := make(chan int, 1)
	go func() {
		first <- serveSniff(s, payload("GET", "/a", "", withHost("other.example", "other.example")), nil)
	}()
	<-de.started
	second := make(chan int, 1)
	go func() { second <- serveSniff(s, payload("GET", "/b", ""), nil) }()
	time.Sleep(400 * time.Millisecond)
	open()
	<-first
	if c := <-second; c != wire.SniffSkip {
		t.Fatalf("report mode must stay open, got %d", c)
	}
	de.mu.Lock()
	defer de.mu.Unlock()
	if len(de.deadlines) != 1 {
		t.Fatalf("the engine ran %d times; the second request's 150 ms budget was spent waiting, it must not run", len(de.deadlines))
	}
	if st := s.Stats(); st.Saturated != 1 {
		t.Fatalf("stats %+v, want the spent request counted as saturated", st)
	}
}

func TestSoftMemoryLimit(t *testing.T) {
	file := func(m map[string]string) func(string) ([]byte, error) {
		return func(name string) ([]byte, error) {
			if v, ok := m[name]; ok {
				return []byte(v), nil
			}
			return nil, errors.New("absent")
		}
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	const v2 = "/sys/fs/cgroup/memory.max"
	const v1 = "/sys/fs/cgroup/memory/memory.limit_in_bytes"
	cases := []struct {
		name string
		env  map[string]string
		fs   map[string]string
		want int64
	}{
		{"operator GOMEMLIMIT wins", map[string]string{"GOMEMLIMIT": "700MiB"}, map[string]string{v2: "2147483648\n"}, 0},
		{"2 GiB container: half", nil, map[string]string{v2: "2147483648\n"}, 1 << 30},
		{"1 GiB container: half", nil, map[string]string{v2: "1073741824\n"}, 512 << 20},
		{"512 MiB container: half", nil, map[string]string{v2: "536870912"}, 256 << 20},
		{"tiny container: floor", nil, map[string]string{v2: "67108864"}, 64 << 20},
		{"huge container: ceiling", nil, map[string]string{v2: "68719476736"}, 1 << 30},
		{"cgroup v1", nil, map[string]string{v1: "1073741824"}, 512 << 20},
		{"cgroup v2 max falls through to v1", nil, map[string]string{v2: "max\n", v1: "1073741824"}, 512 << 20},
		{"no limit visible", nil, nil, memLimitDefault},
		{"v1 unlimited marker", nil, map[string]string{v1: "9223372036854771712"}, memLimitDefault},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, _ := SoftMemoryLimit(env(c.env), file(c.fs))
			if got != c.want {
				t.Fatalf("got %d, want %d", got, c.want)
			}
			var set int64 = -2
			msg := applyMemoryLimit(env(c.env), file(c.fs), func(n int64) int64 { set = n; return 0 })
			if c.want == 0 {
				if set != -2 {
					t.Fatalf("GOMEMLIMIT is the operator's: the runtime limit was set to %d (%s)", set, msg)
				}
			} else if set != c.want {
				t.Fatalf("runtime limit set to %d, want %d (%s)", set, c.want, msg)
			}
		})
	}
}
