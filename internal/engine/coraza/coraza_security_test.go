package coraza

import (
	"os"
	"os/exec"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/engine"
)

// Backlog 2489.20: Coraza v3.8.0 has six published advisories, one of them an
// unrecoverable stack overflow from a deeply nested JSON body (GHSA-6gcq-wc29-5xf2).
// A Go stack overflow is a fatal error, not a panic, so the proof runs the
// request in a child process and reads its exit status.

const nestedChildEnv = "WAF_NESTED_JSON_CHILD"

// nestedJSON builds the GHSA-6gcq-wc29-5xf2 body: more shallow values than
// SecArgumentsLimit first, so the flattening walk stops with "truncated" and no
// error before it reaches the deeply nested tail, which the validity check
// (gjson.Valid, one stack frame per level) then walks in full. The tail is left
// unterminated, which maximises the depth reachable in total bytes.
func nestedJSON(kind string, total int) string {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < 1100; i++ {
		b.WriteString(`"k` + strconv.Itoa(i) + `":1,`)
	}
	b.WriteString(`"z":`)
	open := `[`
	if kind == "object" {
		open = `{"a":`
	}
	b.WriteString(strings.Repeat(open, (total-b.Len())/len(open)))
	return b.String()
}

func TestDeeplyNestedJSONDoesNotCrashProcess(t *testing.T) {
	for _, kind := range []string{"array", "object"} {
		kind := kind
		t.Run(kind, func(t *testing.T) {
			if os.Getenv(nestedChildEnv) == kind {
				// A full prefix of what the core may send (1 MiB). Go's default
				// 1 GB stack ceiling only fails at about ten million levels, a
				// body the plugin never receives, yet 1M levels of recursion
				// cost ~100 MB of stack per request. The child therefore runs
				// with a 16 MiB ceiling: nesting must not drive stack use.
				debug.SetMaxStack(16 << 20)
				body := nestedJSON(kind, MaxBody)
				r := post("/api/v1/items", "application/json", body)
				if _, err := shared.Inspect(t.Context(), r, engine.Options{ParanoiaLevel: 1}); err != nil {
					t.Logf("child inspect returned %v", err)
				}
				t.Log("child-survived")
				return
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestDeeplyNestedJSONDoesNotCrashProcess$/^"+kind+"$", "-test.v", "-test.count=1")
			cmd.Env = append(os.Environ(), nestedChildEnv+"="+kind)
			out, err := cmd.CombinedOutput()
			s := string(out)
			if err != nil || !strings.Contains(s, "child-survived") {
				tail := s
				if len(tail) > 600 {
					tail = tail[:600]
				}
				t.Fatalf("a %s-nested JSON body of %d bytes took the process down: %v\n%s", kind, MaxBody, err, tail)
			}
		})
	}
}

// The plugin must not ship a Coraza older than the security release.
func TestCorazaIsAtLeast381(t *testing.T) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build info")
	}
	for _, d := range bi.Deps {
		if d.Path != "github.com/corazawaf/coraza/v3" {
			continue
		}
		v := strings.TrimPrefix(d.Version, "v")
		parts := strings.SplitN(v, ".", 3)
		if len(parts) != 3 {
			t.Fatalf("unparsable coraza version %q", d.Version)
		}
		nums := [3]int{}
		for i, p := range parts {
			p = strings.SplitN(p, "-", 2)[0]
			n, err := strconv.Atoi(p)
			if err != nil {
				t.Fatalf("unparsable coraza version %q: %v", d.Version, err)
			}
			nums[i] = n
		}
		if nums[0] != 3 || nums[1] < 8 || (nums[1] == 8 && nums[2] < 1) {
			t.Fatalf("coraza %s is below v3.8.1 (GHSA-6gcq-wc29-5xf2, GHSA-6r3q-mjv7-xr8m, GHSA-3wr7-993q-jrff)", d.Version)
		}
		if got := corazaVersion(); got != d.Version {
			t.Fatalf("corazaVersion() = %q, want %q", got, d.Version)
		}
		return
	}
	t.Fatal("coraza module not in build info")
}

// v3.8.0 drops arguments beyond SecArgumentsLimit (1000) from the tail and only
// sets ARGUMENTS_LIMIT_REACHED; without a rule on that flag the rest of the
// arguments are never inspected. Rules 200004 and 200005 of coraza.conf-recommended
// are that rule; the plugin's directives must keep them.
func TestArgumentsLimitIsEnforced(t *testing.T) {
	var q strings.Builder
	for i := 0; i < 1100; i++ {
		if i > 0 {
			q.WriteByte('&')
		}
		q.WriteString("k" + strconv.Itoa(i) + "=v")
	}
	t.Run("query", func(t *testing.T) {
		d := inspect(t, get("/search?"+q.String()), engine.Options{})
		if !d.Interrupted || d.Status != 400 {
			t.Fatalf("1100 query arguments: interrupted=%v status=%d, want a 400 from the arguments-limit rule", d.Interrupted, d.Status)
		}
	})
	t.Run("urlencoded body", func(t *testing.T) {
		d := inspect(t, post("/login", "application/x-www-form-urlencoded", q.String()), engine.Options{})
		if !d.Interrupted || d.Status != 400 {
			t.Fatalf("1100 form arguments: interrupted=%v status=%d, want 400", d.Interrupted, d.Status)
		}
	})
	t.Run("json body", func(t *testing.T) {
		var j strings.Builder
		j.WriteString("{")
		for i := 0; i < 1100; i++ {
			if i > 0 {
				j.WriteByte(',')
			}
			j.WriteString(`"k` + strconv.Itoa(i) + `":"v"`)
		}
		j.WriteString("}")
		d := inspect(t, post("/api/v1/items", "application/json", j.String()), engine.Options{})
		if !d.Interrupted || d.Status != 400 {
			t.Fatalf("1100 JSON values: interrupted=%v status=%d, want 400", d.Interrupted, d.Status)
		}
	})
	t.Run("a normal request is not affected", func(t *testing.T) {
		d := inspect(t, get("/search?q=shoes&page=2"), engine.Options{})
		if d.Interrupted {
			t.Fatalf("benign request interrupted: %v", ruleIDs(d))
		}
	})
}

// Rule 200009 (URI that fails to parse) replaces the URLENCODED_ERROR check
// for bad URIs, which v3.8.0 stopped setting.
func TestUnparsableURIIsRejected(t *testing.T) {
	d := inspect(t, get("/50%off"), engine.Options{})
	if !d.Interrupted || d.Status != 400 {
		t.Fatalf("/50%%off: interrupted=%v status=%d, want 400", d.Interrupted, d.Status)
	}
}
