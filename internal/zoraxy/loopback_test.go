package zoraxy

import (
	"context"
	"net"
	"net/http"
	"sync"
	"testing"
)

// Backlog 2489.20 fix 4: the API key is a bearer token over plain HTTP. It is
// sent to loopback, and to the one address the operator names, nothing else.

func TestAPIKeyIsOnlyDialledOnLoopback(t *testing.T) {
	c := New(18999, "k1", "org.zoraxy.waf")
	if c == nil {
		t.Fatal("no client")
	}
	var mu sync.Mutex
	var dialled []string
	c.HTTP.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, addr)
		mu.Unlock()
		return nil, &net.OpError{Op: "dial", Err: context.DeadlineExceeded}
	}
	if _, _, err := c.Routes(context.Background()); err == nil {
		t.Fatal("expected the unreachable error")
	}
	if len(dialled) == 0 {
		t.Fatal("nothing was dialled")
	}
	for _, a := range dialled {
		host, _, err := net.SplitHostPort(a)
		if err != nil {
			t.Fatalf("dial target %q: %v", a, err)
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			t.Errorf("the API key was sent towards %s, which is not loopback (all dialled: %v)", a, dialled)
		}
	}
}

func TestOnlyTheOperatorNamedAddressIsAddedToLoopback(t *testing.T) {
	cases := []struct {
		extra string
		want  []string
	}{
		{"", []string{"http://127.0.0.1:8000", "http://[::1]:8000"}},
		{"10.0.5.5:8000", []string{"http://127.0.0.1:8000", "http://[::1]:8000", "http://10.0.5.5:8000"}},
		{" zoraxy.lan:9443 ", []string{"http://127.0.0.1:8000", "http://[::1]:8000", "http://zoraxy.lan:9443"}},
		{"[fd00::5]:8000", []string{"http://127.0.0.1:8000", "http://[::1]:8000", "http://[fd00::5]:8000"}},
		{"10.0.5.5", []string{"http://127.0.0.1:8000", "http://[::1]:8000"}},
		{"10.0.5.5:0", []string{"http://127.0.0.1:8000", "http://[::1]:8000"}},
		{"10.0.5.5:99999", []string{"http://127.0.0.1:8000", "http://[::1]:8000"}},
		{"evil.example/x:80", []string{"http://127.0.0.1:8000", "http://[::1]:8000"}},
		{"user@evil.example:80", []string{"http://127.0.0.1:8000", "http://[::1]:8000"}},
		{":8000", []string{"http://127.0.0.1:8000", "http://[::1]:8000"}},
	}
	for _, c := range cases {
		got := candidates(8000, c.extra)
		if len(got) != len(c.want) {
			t.Errorf("extra %q: %v, want %v", c.extra, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("extra %q: %v, want %v", c.extra, got, c.want)
				break
			}
		}
	}
	if NewAt(8000, "", "id", "10.0.5.5:8000") != nil || NewAt(0, "k", "id", "") != nil {
		t.Fatal("no key or port must give no client")
	}
}
