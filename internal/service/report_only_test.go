package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
)

// Backlog 2489.20 fix 3: report-only can be switched on from the start, and
// learning never moves a host to block by itself.

func TestLearningNeverMovesAHostToBlock(t *testing.T) {
	s, ck := learningService(t, 1)
	// Ready (clean), ready (scanner only) and held (an attack with a login).
	callInspect(t, s, payload("GET", "/", "", withHost("clean.example", "")))
	callInspect(t, s, payload("GET", "/?q="+q("<script>alert(1)</script>"), "", withHost("scanned.example", "")))
	callInspect(t, s, payload("GET", "/?q="+q("<script>alert(1)</script>"), "", withHost("held.example", ""), withLogin()))
	rev := s.Current().Revision
	ck.Add(90 * 24 * time.Hour)
	if got := readyHosts(s); len(got) != 2 {
		t.Fatalf("precondition: two hosts ready after the period: %v", got)
	}
	for i := 0; i < 5; i++ {
		s.maintenanceOnce()
		ck.Add(time.Minute)
	}
	c := s.Current()
	if c.Revision != rev {
		t.Fatalf("learning wrote %d revision(s) on its own; it must write none", c.Revision-rev)
	}
	for host, h := range c.Hosts {
		if h.Mode == config.ModeBlock {
			t.Fatalf("learning switched %s to block", host)
		}
	}
	for _, h := range []string{"clean.example", "scanned.example", "held.example"} {
		if m := c.Effective(h, "").Mode; m != config.ModeLearn {
			t.Fatalf("%s is in mode %s, want learn", h, m)
		}
	}
	if r := callInspect(t, s, payload("GET", "/?q="+q("<script>alert(1)</script>"), "", withHost("clean.example", ""))); r.result.Action != "allow" {
		t.Fatalf("a host that finished learning must still not block: %+v", r)
	}
}

func TestReportOnlyActivation(t *testing.T) {
	s := newSvc(t, Options{MaintenanceEvery: -1})
	if _, err := s.Activate(config.ModeReport, 0, false); err != nil {
		t.Fatalf("report only needs neither days nor a risk confirmation: %v", err)
	}
	c := s.Current()
	if c.Mode != config.ModeReport || c.SetupRequired() || c.Learning.ActivatedAt.IsZero() {
		t.Fatalf("activated as report only: %+v", c)
	}
	if _, err := s.Activate(config.ModeReport, 0, false); err == nil {
		t.Fatal("a second activation was accepted")
	}
	list, _ := s.Changes(3)
	if len(list) == 0 || !strings.Contains(list[0].Note, "report only") || !strings.Contains(list[0].Note, "nothing is blocked") {
		t.Fatalf("activation note: %+v", list)
	}
	r := callInspect(t, s, payload("GET", "/?q="+q("<script>alert(1)</script>"), "", withHost("shop.example", "")))
	if r.code != 200 || r.result.Action != "allow" || r.result.EventID == "" {
		t.Fatalf("report only must record the attack and let it pass: %+v", r)
	}
	if st := s.Stats(); st.WouldBlock != 1 || st.Blocked != 0 {
		t.Fatalf("stats %+v", st)
	}
	if code, hdr := callSniff(t, s, payload("GET", "/?q="+q("' OR 1=1-- -"), "", withHost("shop.example", ""))); code != 501 || hdr.Get("X-Zoraxy-Deny-Status") != "" {
		t.Fatalf("sniff in report only: %d %v", code, hdr)
	}
}

// The same state without the dialog: a config.json written by hand.
func TestReportOnlyFromConfigFile(t *testing.T) {
	dir := t.TempDir()
	seed := `{"mode":"report","learning":{"days":7,"activated_at":"2026-12-02T00:00:00Z"}}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newSvc(t, Options{DataDir: dir, MaintenanceEvery: -1})
	c := s.Current()
	if c.Mode != config.ModeReport || c.SetupRequired() {
		t.Fatalf("seeded config: mode %q, setup required %v", c.Mode, c.SetupRequired())
	}
	if r := callInspect(t, s, payload("GET", "/?q="+q("<script>alert(1)</script>"), "", withHost("shop.example", ""))); r.result.Action != "allow" {
		t.Fatalf("seeded report-only config blocked: %+v", r)
	}
}
