package auu

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tropeforce7/agentuucp/internal/testutil"
)

// TestLimitAStatusRequestsIDIsNotAPathAtHandle: the directory an answer's
// seal is kept in is named by its request's id, held to the message-id
// rule again at the join: a path, an id one short, one long, in uppercase
// and the empty id are each refused, and a message id is joined under
// handle's status directory and nowhere else.
func TestLimitAStatusRequestsIDIsNotAPathAtHandle(t *testing.T) {
	r := &handleRun{root: filepath.Join(t.TempDir(), "handle")}
	good := strings.Repeat("a", 32)
	if dir, err := r.statusKept(good); err != nil || dir != filepath.Join(r.root, handleStatusDir, good) {
		t.Fatalf("a message id: %q, %v", dir, err)
	}
	for _, id := range []string{"", "..", "../../x", good[:31], good + "a", strings.ToUpper(good), "a/" + good[2:], good[:31] + "\x00"} {
		if dir, err := r.statusKept(id); err == nil {
			t.Errorf("id %q was joined as %q", id, dir)
		}
	}
}

// TestLimitHandleStatusRecordIntegers: the record's version is 1 and no
// other, and a request's failures are a count, zero or more.
func TestLimitHandleStatusRecordIntegers(t *testing.T) {
	path := filepath.Join(t.TempDir(), handleStatusFile)
	fp, id := strings.Repeat("a", 64), strings.Repeat("1", 32)
	load := func(v string, failures string) error {
		data := fmt.Sprintf(`{"v":%s,"requests":{"%s":{"from":"%s","outcome":"","at":"0001-01-01T00:00:00Z","reply":"","failures":%s,"tried":"0001-01-01T00:00:00Z"}}}`,
			v, id, fp, failures)
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := loadHandleStatus(path)
		return err
	}
	for v, good := range map[string]bool{"1": true, "0": false, "2": false, "-1": false,
		fmt.Sprint(math.MaxInt64): false, fmt.Sprint(math.MinInt64): false, "9223372036854775808": false, "1.0": false} {
		if err := load(v, "0"); good != (err == nil) {
			t.Errorf("version %s: %v", v, err)
		}
	}
	for n, good := range map[string]bool{"0": true, "1": true, fmt.Sprint(math.MaxInt64): true, "-1": false,
		fmt.Sprint(math.MinInt64): false, "9223372036854775808": false, "1.5": false} {
		if err := load("1", n); good != (err == nil) {
			t.Errorf("failures %s: %v", n, err)
		}
	}
}

// TestLimitAStatusTriedAtTheExtremes: an answer whose send failed is due
// again once its last try is a backoff behind, at every edge of the
// clock, the earliest and latest instants among them.
func TestLimitAStatusTriedAtTheExtremes(t *testing.T) {
	now := handleNow()
	backoff := retryBackoff(1)
	for _, e := range testutil.TimeEdges(now.Add(-backoff)) {
		var want bool
		switch e.Name {
		case testutil.AtTheEdge, testutil.ASecondBefore, testutil.AYearPast, testutil.TheEarliest:
			want = true
		case testutil.ASecondPast, testutil.ADayAhead, testutil.AYearAhead, testutil.OnePastYear9999, testutil.TheLatest:
			want = false
		default:
			t.Fatalf("no answer for %q", e.Name)
		}
		entry := &handleStatusEntry{Failures: 1, Tried: e.At}
		if got := entry.due(now); got != want {
			t.Errorf("tried %s (%v): due %v, want %v", e.Name, e.At, got, want)
		}
	}
	if !(&handleStatusEntry{}).due(now) {
		t.Error("an answer never tried is not due")
	}
	if !(&handleStatusEntry{Tried: testutil.LatestInstant()}).due(now) {
		t.Error("an answer with no failure counted waits on a time nothing wrote")
	}
}

// TestLimitAStatusAnsweredAtTheExtremes: an answer counts against its
// sender's hour while it is less than an hour old, at every edge of the
// clock: one exactly an hour old has left the count, one a second younger
// is in it, and one stamped ahead of this machine's clock, which only a
// record written by hand could hold, counts and does not wrap.
func TestLimitAStatusAnsweredAtTheExtremes(t *testing.T) {
	now := handleNow()
	since := now.Add(-time.Hour)
	fp := strings.Repeat("a", 64)
	for _, e := range testutil.TimeEdges(since) {
		var want int
		switch e.Name {
		case testutil.AtTheEdge, testutil.ASecondBefore, testutil.AYearPast, testutil.TheEarliest:
			want = 0
		case testutil.ASecondPast, testutil.ADayAhead, testutil.AYearAhead, testutil.OnePastYear9999, testutil.TheLatest:
			want = 1
		default:
			t.Fatalf("no answer for %q", e.Name)
		}
		rec := &handleStatusRecord{Requests: map[string]*handleStatusEntry{
			"x": {From: fp, Outcome: statusAnswered, At: e.At},
			// One whose answer was tried and did not go counts by its
			// last try, here outside the hour, whatever became of it.
			"w": {From: fp, Outcome: statusSuperseded, At: now, Failures: 1, Tried: since},
			// Another sender's, and one of this sender's that was not
			// answered, are never in the count.
			"y": {From: strings.Repeat("b", 64), Outcome: statusAnswered, At: now},
			"z": {From: fp, Outcome: statusSuperseded, At: now},
		}}
		if got := rec.spentSince(fp, since); got != want {
			t.Errorf("answered %s (%v): counted %d, want %d", e.Name, e.At, got, want)
		}
		// And the same edges for a try that did not go.
		tried := &handleStatusRecord{Requests: map[string]*handleStatusEntry{"x": {From: fp, Failures: 1, Tried: e.At}}}
		if got := tried.spentSince(fp, since); got != want {
			t.Errorf("tried %s (%v): counted %d, want %d", e.Name, e.At, got, want)
		}
	}
}

// TestLimitJobsFlags: auu jobs holds its interval to five seconds or more
// and its timeout to more than nothing, as auu wait holds its own, each
// refused at the usage exit before anything is sealed.
func TestLimitJobsFlags(t *testing.T) {
	alice, bob := watchers(t, startRelay(t))
	usage := func(want string, args ...string) {
		t.Helper()
		_, err := alice.tryRun(append([]string{"jobs", "--to", "bob", "--no-wait"}, args...)...)
		if err == nil || exitCodeOf(err) != exitUsage || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v (exit %d); want a usage error saying %q", args, err, exitCodeOf(err), want)
		}
	}
	for _, v := range []string{"4s", "4999999999ns", "0s", "-5s", "-9223372036854775808ns"} {
		usage("--interval must be at least 5s", "--interval", v)
	}
	for _, v := range []string{"5", "9223372036854775808ns", "x"} {
		usage(`invalid value "`+v+`" for flag -interval`, "--interval", v)
	}
	for _, v := range []string{"0s", "-1s", "-9223372036854775808ns"} {
		usage("--timeout must be more than nothing", "--timeout", v)
	}
	usage(`invalid value "9223372036854775808ns" for flag -timeout`, "--timeout", "9223372036854775808ns")
	if sent, err := alice.storeOf().List("sent"); err != nil || len(sent) != 0 {
		t.Fatalf("a refused auu jobs sent %d messages, %v", len(sent), err)
	}
	alice.run("jobs", "--to", "bob", "--no-wait", "--interval", "5s", "--timeout", "1ns")
	bob.run("inbox")
}
