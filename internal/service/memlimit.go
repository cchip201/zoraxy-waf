package service

import (
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// The plugin runs as a child of Zoraxy inside a container with a fixed memory
// budget, and the "Speed" setting lets the heap grow to several times its live
// size before a collection. A soft limit makes the collector work harder as the
// heap nears the budget instead of letting the kernel kill the plugin (a plugin
// that dies is disabled by Zoraxy for good). It never rejects an allocation.
const (
	memLimitMin     = 64 << 20  // below this the collector would run all the time
	memLimitMax     = 1 << 30   // a request body is at most 1 MiB; more is never needed
	memLimitDefault = 384 << 20 // when no container limit is visible
)

// memLimitFiles hold the container's memory limit: cgroup v2, then cgroup v1.
var memLimitFiles = []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"}

// SoftMemoryLimit picks the soft limit in bytes: half of the container's limit
// (Zoraxy itself lives in the same container), kept between memLimitMin and
// memLimitMax, or memLimitDefault when no limit is visible. It returns 0 when
// the operator set GOMEMLIMIT, which the Go runtime already honours.
func SoftMemoryLimit(getenv func(string) string, readFile func(string) ([]byte, error)) (limit int64, source string) {
	if getenv("GOMEMLIMIT") != "" {
		return 0, "GOMEMLIMIT"
	}
	for _, f := range memLimitFiles {
		b, err := readFile(f)
		if err != nil {
			continue
		}
		v := strings.TrimSpace(string(b))
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 || n >= 1<<50 { // "max", garbage, or the cgroup v1 "unlimited" value
			continue
		}
		limit = n / 2
		if limit < memLimitMin {
			limit = memLimitMin
		}
		if limit > memLimitMax {
			limit = memLimitMax
		}
		return limit, "container limit " + f
	}
	return memLimitDefault, "default"
}

// ApplyMemoryLimit sets the soft limit for this process and says what it did.
func ApplyMemoryLimit() string {
	return applyMemoryLimit(os.Getenv, os.ReadFile, debug.SetMemoryLimit)
}

func applyMemoryLimit(getenv func(string) string, readFile func(string) ([]byte, error), set func(int64) int64) string {
	limit, source := SoftMemoryLimit(getenv, readFile)
	if limit == 0 {
		return "memory limit: " + source + " (set by the operator)"
	}
	set(limit)
	return "memory limit: " + strconv.FormatInt(limit>>20, 10) + " MiB soft (" + source + ")"
}
