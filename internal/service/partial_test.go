package service

import (
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

// Backlog 2489.32 D: a slow client must never be failed because of the body
// sniff. Zoraxy stops waiting for a late prefix and sends what arrived with
// body_partial set; the upload goes on to the upstream either way.

func latePrefix() payloadOpt {
	return func(p *wire.InspectPayload) { p.BodyIncluded, p.BodyTruncated, p.BodyPartial = true, true, true }
}

// A late prefix is not an oversize body: with reject_oversize on in block mode it
// still passes (it was 413 before: the slow upload was refused as "too large").
func TestLatePrefixIsNeverOversize(t *testing.T) {
	s := newSvc(t, Options{})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.RejectOversize = true })
	clean := payload("POST", "/upload", "name=report&data="+strings.Repeat("a", 500), latePrefix())
	r := callInspect(t, s, clean)
	if r.result.Action != "allow" || r.result.Status != 0 {
		t.Fatalf("a slow clean upload must pass in block mode with reject_oversize: %+v", r)
	}
	if st := s.Stats(); st.Oversize != 0 || st.Allowed != 1 {
		t.Fatalf("a late prefix must not count as oversize: %+v", st)
	}
	// The same body announced as cut (not late) is still rejected: nothing else changed.
	cut := payload("POST", "/upload", "name=report&data="+strings.Repeat("a", 500), truncated())
	if r := callInspect(t, s, cut); r.result.Action != "deny" || r.result.Status != 413 {
		t.Fatalf("a cut body must still be 413 with reject_oversize: %+v", r)
	}
}

// What arrived is still inspected: an attack in the late prefix is seen,
// reported (report mode) or refused (block mode), with partial coverage.
func TestLatePrefixIsStillInspected(t *testing.T) {
	s := newSvc(t, Options{})
	setMode(t, s, config.ModeReport)
	attack := payload("POST", "/submit", attackBodies["sqli-union"], latePrefix())
	r := callInspect(t, s, attack)
	if r.result.Action != "allow" || r.result.EventID == "" {
		t.Fatalf("report mode must pass it and record it: %+v", r)
	}
	ev, _ := s.Events().Get(r.result.EventID)
	if ev.Action != events.ActionWouldBlock || ev.Coverage != "partial" {
		t.Fatalf("event %+v", ev)
	}
	setMode(t, s, config.ModeBlock)
	if r := callInspect(t, s, attack); r.result.Action != "deny" || r.result.Status != 403 {
		t.Fatalf("block mode must refuse an attack in what arrived: %+v", r)
	}
}

// The overview note "Zoraxy sends only N KiB of each request body" is about the
// size Zoraxy cuts at. A late prefix of a few bytes says nothing about it.
func TestLatePrefixDoesNotNoteAZoraxyBodyCap(t *testing.T) {
	s := newSvc(t, Options{})
	setMode(t, s, config.ModeReport)
	p := payload("POST", "/upload", "a=1&b=2", latePrefix())
	p.Header["Content-Length"] = []string{"5000"}
	postSniff(t, s, p)
	if h := s.Health(); h.ZoraxyBodyKB != 0 || h.BodiesMissing != 0 {
		t.Fatalf("a slow client raised a Zoraxy body note: %+v", h)
	}
	// An empty late prefix (nothing delivered yet) is a delivered, empty body: not "missing".
	p = payload("POST", "/upload", "", latePrefix())
	p.Header["Content-Length"] = []string{"5000"}
	postSniff(t, s, p)
	if h := s.Health(); h.ZoraxyBodyKB != 0 || h.BodiesMissing != 0 {
		t.Fatalf("an empty late prefix was counted as a missing body: %+v", h)
	}
}

// More than the host inspects did arrive: that is oversize, late or not.
func TestLatePrefixBeyondTheHostCapIsOversize(t *testing.T) {
	s := newSvc(t, Options{})
	setMode(t, s, config.ModeBlock, func(c *config.Config) { c.RejectOversize = true; c.MaxBodyKB = 1 })
	p := payload("POST", "/upload", "name=report&data="+strings.Repeat("a", 4000), latePrefix())
	if r := callInspect(t, s, p); r.result.Action != "deny" || r.result.Status != 413 {
		t.Fatalf("4000 bytes arrived for a 1 KiB host cap: %+v", r)
	}
}
