package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/alerts"
)

// Backlog 2489.20 fix 4: alert sink tokens and webhook paths never appear in
// the change list the UI shows.

const (
	secretToken = "tok-5ecret-0123456789"
	secretPath  = "/services/T000/B000/WEBHOOKSECRET"
)

func withSinks(c Config, sinks ...alerts.Sink) Config {
	c.Alerts.Sinks = sinks
	return c
}

func leaks(s string) bool {
	return strings.Contains(s, secretToken) || strings.Contains(s, "WEBHOOKSECRET") || strings.Contains(s, "other-5ecret")
}

func TestDiffNeverShowsSinkSecrets(t *testing.T) {
	base := Default()
	json := alerts.Sink{ID: "mon", Name: "Monitoring", Format: "json", URL: "https://mon.example.com/hook", Token: secretToken}
	text := alerts.Sink{ID: "mm", Name: "Mattermost", Format: "text", URL: "https://chat.example.com" + secretPath}
	cases := map[string][2]Config{
		"added":         {base, withSinks(base, json, text)},
		"removed":       {withSinks(base, json, text), base},
		"token changed": {withSinks(base, json), withSinks(base, alerts.Sink{ID: "mon", Name: "Monitoring", Format: "json", URL: "https://mon.example.com/hook", Token: "other-5ecret"})},
		"path changed":  {withSinks(base, text), withSinks(base, alerts.Sink{ID: "mm", Name: "Mattermost", Format: "text", URL: "https://chat.example.com/services/T1/B1/other-5ecret"})},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ch := Diff(c[0], c[1])
			var seen bool
			for _, x := range ch {
				if x.Field == "alerts.sinks" {
					seen = true
				}
				if leaks(x.Field + x.From + x.To) {
					t.Fatalf("change %q leaks a secret: from=%q to=%q", x.Field, x.From, x.To)
				}
			}
			if !seen {
				t.Fatalf("a change of the receivers must still be listed: %+v", ch)
			}
		})
	}
	// A token-only change must not read as "nothing changed".
	ch := Diff(withSinks(base, json), withSinks(base, alerts.Sink{ID: "mon", Name: "Monitoring", Format: "json", URL: "https://mon.example.com/hook", Token: "other-5ecret"}))
	for _, x := range ch {
		if x.Field == "alerts.sinks" && x.From == x.To {
			t.Fatalf("token change looks like no change: %+v", x)
		}
	}
}

// A history file written by an older build holds the values verbatim; reading
// it for the UI must clean them.
func TestHistoryCleansEntriesWrittenByOlderBuilds(t *testing.T) {
	dir := t.TempDir()
	raw := `{"id":"mon","name":"Monitoring","format":"json","url":"https://mon.example.com/hook","token":"` + secretToken + `"}, {"id":"mm","name":"Mattermost","format":"text","url":"https://chat.example.com` + secretPath + `"}`
	entry := HistoryEntry{Time: time.Now(), Revision: 7, Changes: []Change{
		{Field: "alerts.sinks", From: "[]", To: raw},
		{Field: "crowdsec.api_key", From: "", To: "changed"},
		{Field: "mode", From: "off", To: "report"},
	}, Snapshot: withSinks(Default(), alerts.Sink{ID: "mon", Name: "Monitoring", Format: "json", URL: "https://mon.example.com/hook", Token: secretToken})}
	if err := AppendHistory(dir, entry); err != nil {
		t.Fatal(err)
	}
	list, err := History(dir, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("history: %v %+v", err, list)
	}
	for _, c := range list[0].Changes {
		if leaks(c.From + c.To) {
			t.Fatalf("history shows %q: from=%q to=%q", c.Field, c.From, c.To)
		}
		if c.Field == "mode" && (c.From != "off" || c.To != "report") {
			t.Fatalf("an ordinary change was altered: %+v", c)
		}
	}
	// The snapshot is what a restore needs: it keeps the token, on disk only.
	snap, err := Snapshot(dir, 7)
	if err != nil || len(snap.Alerts.Sinks) != 1 || snap.Alerts.Sinks[0].Token != secretToken {
		t.Fatalf("restore must keep the token: %v %+v", err, snap.Alerts.Sinks)
	}
	// A new-format entry passes through unchanged.
	b, _ := os.ReadFile(filepath.Join(dir, "history.jsonl"))
	if !strings.Contains(string(b), secretToken) {
		t.Fatal("the on-disk snapshot lost the token a restore needs")
	}
	ch := Diff(Default(), withSinks(Default(), alerts.Sink{ID: "mon", Name: "Monitoring", Format: "json", URL: "https://mon.example.com/hook", Token: secretToken}))
	again := publicChanges(ch)
	for i := range ch {
		if ch[i] != again[i] {
			t.Fatalf("a redacted change must pass through unchanged: %+v vs %+v", ch[i], again[i])
		}
	}
}
