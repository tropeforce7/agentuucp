package auu

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tropeforce7/agentuucp/internal/envelope"
	"github.com/tropeforce7/agentuucp/internal/jobstatus"
	"github.com/tropeforce7/agentuucp/internal/message"
	"github.com/tropeforce7/agentuucp/internal/store"
	"github.com/tropeforce7/agentuucp/internal/wire"
)

// A caller asks handle for the state of its jobs, and auu jobs reads the
// answer.

// requestStatus sends bob a status request from u, without waiting.
func (u *user) requestStatus(t *testing.T, more ...string) jobsJSON {
	t.Helper()
	var out jobsJSON
	args := append([]string{"jobs", "--to", "bob", "--no-wait", "--json"}, more...)
	if err := json.Unmarshal([]byte(u.run(args...)), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// statusAnswer is the one reply u holds to a request, with its section.
func statusAnswer(t *testing.T, u *user, req jobsJSON) (*store.Stored, *jobstatus.Answer) {
	t.Helper()
	m := oneAnswerOn(t, u, req.Thread)
	ans, err := jobstatus.CheckAnswerSections(m.Inner.Sections, m.Inner.Body)
	if err != nil || ans == nil {
		t.Fatalf("the reply to the status request carries no answer: %v\n%s", err, m.Inner.Body.Text)
	}
	if m.Inner.Body.InReplyTo != req.Request {
		t.Fatalf("the answer is in reply to %s; the request was %s", m.Inner.Body.InReplyTo, req.Request)
	}
	return m, ans
}

// statusRecordOf is what handle wrote down of the requests.
func (h *handlerHost) statusRecord(t *testing.T) *handleStatusRecord {
	t.Helper()
	rec, err := loadHandleStatus(filepath.Join(h.home, "handle", handleStatusFile))
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// withCarol is a second asker of bob's, a peer of his as alice is.
func withCarol(t *testing.T, bob *handlerHost) *user {
	t.Helper()
	_, _, relays := bob.opened()
	carol := newUser(t, "carol", relays[0].URL)
	carol.run("peers", "add", bob.exportLine())
	bob.run("peers", "add", carol.exportLine())
	return carol
}

// A caller is told its own jobs and nobody else's: the answer lists the
// asker's job as the ledger has it, and nothing of another asker's, in
// its section or in its text; and an id that is another's job reads
// exactly as an id that is nobody's, unknown and nothing more.
func TestACallerIsToldItsOwnJobsAndNobodyElses(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	carol := withCarol(t, bob)
	t.Setenv(handlerScript, "reply:done")
	mine := alice.sendTo(t, "documents", "alice's job", "x")
	theirs := carol.sendTo(t, "documents", "carol's job", "y")
	if report, err, stderr := bob.handleRound(t); err != nil || len(report.Jobs) != 2 {
		t.Fatalf("the round: %+v, %v\n%s", report, err, stderr)
	}
	job := bob.ledger(t).Jobs[mine.ID]

	req := alice.requestStatus(t)
	before, err := os.ReadFile(filepath.Join(bob.home, "handle", handleLedgerFile))
	if err != nil {
		t.Fatal(err)
	}
	bob.handleRound(t)
	// The ledger is not the status's to write: the same bytes after.
	if after, _ := os.ReadFile(filepath.Join(bob.home, "handle", handleLedgerFile)); !bytes.Equal(before, after) {
		t.Fatal("answering a status request rewrote the ledger")
	}
	m, ans := statusAnswer(t, alice, req)
	want := jobstatus.Job{ID: mine.ID, Thread: mine.Thread, Channel: "documents", State: "succeeded", Attempt: 1,
		Arrived: job.Arrived, Started: job.Started, Ended: job.Ended, Reply: job.Reply}
	if len(ans.Jobs) != 1 || ans.Jobs[0] != want || ans.More != 0 {
		t.Fatalf("the answer: %+v; want the one job %+v", ans, want)
	}
	if m.Inner.Body.Text != "handle: 1 job\n"+want.Line() || m.Inner.Body.Subject != jobstatus.RequestSubject {
		t.Fatalf("the answer's text and subject: %q, %q", m.Inner.Body.Text, m.Inner.Body.Subject)
	}
	raw, _ := json.Marshal(m.Inner)
	for _, secret := range []string{theirs.ID, theirs.Thread, "import", "carol"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("the answer to alice carries %q, which is not hers to be told", secret)
		}
	}
	if e := bob.statusRecord(t).Requests[req.Request]; e == nil || e.Outcome != statusAnswered || e.Reply != m.Inner.ID {
		t.Fatalf("the record of the request: %+v", e)
	}
	if rec := bob.stored(store.Inbox, req.Request); rec == nil || !rec.Read {
		t.Fatal("the answered request is not marked read")
	}

	// Named ids: her own, carol's, and one that is nobody's.
	nobody := strings.Repeat("e", 32)
	named := alice.requestStatus(t, mine.ID, theirs.ID, nobody)
	bob.handleRound(t)
	_, ans = statusAnswer(t, alice, named)
	if len(ans.Jobs) != 3 || ans.Jobs[0] != want ||
		ans.Jobs[1] != (jobstatus.Job{ID: theirs.ID, State: "unknown"}) ||
		ans.Jobs[2] != (jobstatus.Job{ID: nobody, State: "unknown"}) {
		t.Fatalf("the answer to named ids: %+v", ans.Jobs)
	}
	// And a second round answers nothing again.
	bob.handleRound(t)
	if got := answersOn(t, alice, named.Thread); len(got) != 1 {
		t.Fatalf("%d answers to one request", len(got))
	}
}

// Each state reads as itself: a job in review, one skipped by the first
// start, one queued behind a paused route, as the ledger has them.
func TestAStatusAnswerSaysEachState(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandlerCold(t)
	backlog := alice.sendTo(t, "documents", "before the route", "x")
	captureStderr(t, func() { bob.run("handle", "run", "--once") })
	t.Setenv(handlerScript, "exit:3")
	failed := alice.sendTo(t, "documents", "fails", "x")
	bob.handleRound(t)
	bob.run("handle", "pause", "import")
	queued := alice.sendTo(t, "documents", "waits", "x")
	bob.handleRound(t)

	req := alice.requestStatus(t)
	bob.handleRound(t)
	_, ans := statusAnswer(t, alice, req)
	got := map[string]jobstatus.Job{}
	for _, j := range ans.Jobs {
		got[j.ID] = j
	}
	if j := got[backlog.ID]; j.State != "skipped" || j.By != "first-start" || j.Attempt != 0 || j.Reply != "" {
		t.Errorf("the backlog's job: %+v", j)
	}
	if j := got[failed.ID]; j.State != "failed" || !j.Review || j.Attempt != 1 || j.Reply == "" || j.Ended.IsZero() {
		t.Errorf("the failed job: %+v", j)
	}
	if j := got[queued.ID]; j.State != "queued" || j.Review || j.Attempt != 0 || !j.Started.IsZero() {
		t.Errorf("the queued job: %+v", j)
	}
	// Newest admission first.
	if len(ans.Jobs) != 3 || ans.Jobs[0].ID != queued.ID || ans.Jobs[2].ID != backlog.ID {
		t.Errorf("the order: %+v", ans.Jobs)
	}
}

// plantJobs writes n finished jobs of a sender's into bob's ledger, each
// under an id and a seq of its own.
func (h *handlerHost) plantJobs(t *testing.T, from string, n int) []string {
	t.Helper()
	led := h.ledger(t)
	var ids []string
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("%032x", 0xabc000+led.NextSeq)
		led.Jobs[id] = &handleJob{Route: "import", Revision: strings.Repeat("0", 16), Channel: "documents",
			Thread: fmt.Sprintf("%032x", 0xdef000+led.NextSeq), From: from, Seq: led.NextSeq, State: jobSucceeded,
			Attempt: 1, Started: handleNow(), Ended: handleNow()}
		led.NextSeq++
		ids = append(ids, id)
	}
	if err := led.save(); err != nil {
		t.Fatal(err)
	}
	return ids
}

// An answer lists fifty jobs at most, the newest, and says how many it
// left out: with fifty there are none left out, with fifty-one there is
// one, the oldest. A request naming fifty ids is answered with all fifty.
func TestAStatusAnswerListsFiftyJobsAndCountsTheRest(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	ids := bob.plantJobs(t, alice.exportFingerprint(), jobstatus.MaxJobs)
	req := alice.requestStatus(t)
	bob.handleRound(t)
	_, ans := statusAnswer(t, alice, req)
	if len(ans.Jobs) != 50 || ans.More != 0 || ans.Jobs[0].ID != ids[49] || ans.Jobs[49].ID != ids[0] {
		t.Fatalf("fifty jobs: %d listed, %d more, first %s", len(ans.Jobs), ans.More, ans.Jobs[0].ID)
	}
	bob.plantJobs(t, alice.exportFingerprint(), 1)
	req = alice.requestStatus(t)
	bob.handleRound(t)
	m, ans := statusAnswer(t, alice, req)
	if len(ans.Jobs) != 50 || ans.More != 1 || ans.Jobs[49].ID != ids[1] {
		t.Fatalf("fifty-one jobs: %d listed, %d more, last %s; want the oldest left out", len(ans.Jobs), ans.More, ans.Jobs[49].ID)
	}
	if !strings.HasSuffix(m.Inner.Body.Text, "\nand 1 more, older; name a job's message id to ask about it") {
		t.Errorf("the text does not say the one left out:\n%s", m.Inner.Body.Text)
	}
	req = alice.requestStatus(t, ids...)
	bob.handleRound(t)
	if _, ans = statusAnswer(t, alice, req); len(ans.Jobs) != 50 || ans.More != 0 || ans.Jobs[0].ID != ids[0] {
		t.Fatalf("fifty named: %d listed, %d more, first %s; want them in the order asked", len(ans.Jobs), ans.More, ans.Jobs[0].ID)
	}
	if _, err := alice.tryRun(append([]string{"jobs", "--to", "bob", "--no-wait"}, append(ids, strings.Repeat("e", 32))...)...); err == nil ||
		!strings.Contains(err.Error(), "51 ids, at most 50") || exitCodeOf(err) != exitUsage {
		t.Fatalf("fifty-one ids: %v", err)
	}
}

// Several requests from one sender waiting at one pass cost one answer:
// the newest is answered and the others are written down as superseded,
// with no reply; another sender's is answered as its own.
func TestOnlyTheNewestOfASendersWaitingRequestsIsAnswered(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	carol := withCarol(t, bob)
	first, second, third := alice.requestStatus(t), alice.requestStatus(t), alice.requestStatus(t)
	hers := carol.requestStatus(t)
	posts := losingGateway(t, bob.user, 0)
	bob.handleRound(t)
	if n := posts.Load(); n != 2 {
		t.Fatalf("%d replies posted for four requests from two senders; want two", n)
	}
	rec := bob.statusRecord(t)
	for id, want := range map[string]string{first.Request: statusSuperseded, second.Request: statusSuperseded,
		third.Request: statusAnswered, hers.Request: statusAnswered} {
		if e := rec.Requests[id]; e == nil || e.Outcome != want {
			t.Errorf("request %s: %+v; want %s", id[:8], e, want)
		}
	}
	statusAnswer(t, alice, third)
	statusAnswer(t, carol, hers)
	if n := len(answersOn(t, alice, first.Thread)) + len(answersOn(t, alice, second.Thread)); n != 0 {
		t.Fatalf("%d answers to superseded requests", n)
	}
}

// No sender is answered more than sixty times in an hour: the sixtieth
// answer goes, the sixty-first request is written down as over budget and
// left unanswered, and an hour later the sender is answered again.
func TestASenderIsAnsweredSixtyTimesAnHour(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	fp := alice.exportFingerprint()
	plant := func(n int) {
		rec := bob.statusRecord(t)
		for i := 0; i < n; i++ {
			rec.Requests[fmt.Sprintf("%032x", 0x5000+i)] = &handleStatusEntry{From: fp, Outcome: statusAnswered,
				At: handleNow(), Reply: fmt.Sprintf("%032x", 0x6000+i)}
		}
		if err := rec.save(); err != nil {
			t.Fatal(err)
		}
	}
	plant(handleStatusPerHour - 1)
	sixtieth := alice.requestStatus(t)
	bob.handleRound(t)
	statusAnswer(t, alice, sixtieth)

	over := alice.requestStatus(t)
	_, _, stderr := bob.handleRound(t)
	if e := bob.statusRecord(t).Requests[over.Request]; e == nil || e.Outcome != statusOverBudget || e.Reply != "" {
		t.Fatalf("the sixty-first request: %+v", e)
	}
	if !strings.Contains(stderr, "status requests from alice are over 60 an hour; left unanswered") {
		t.Errorf("the over-budget request was not said:\n%s", stderr)
	}
	if got := answersOn(t, alice, over.Thread); len(got) != 0 {
		t.Fatalf("%d answers to a request over the budget", len(got))
	}
	// Another sender is not held to alice's count.
	carol := withCarol(t, bob)
	hers := carol.requestStatus(t)
	bob.handleRound(t)
	statusAnswer(t, carol, hers)

	moveClock(t, time.Hour+time.Second)
	later := alice.requestStatus(t)
	bob.handleRound(t)
	statusAnswer(t, alice, later)
}

// An answer whose send did not get through is sent again as the same
// envelope, saying the list it was first sealed with, so the asker holds
// one answer: the relay's answer to the first post is lost, a job is
// taken in between, and the second post is the first's bytes.
func TestAStatusAnswerIsSealedOnceAndPostedAgain(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	req := alice.requestStatus(t)
	posts := losingGateway(t, bob.user, 1)
	_, _, stderr := bob.handleRound(t)
	e := bob.statusRecord(t).Requests[req.Request]
	if e == nil || e.Outcome != "" || e.Failures != 1 || e.Reply != "" {
		t.Fatalf("after the lost answer the request is %+v\n%s", e, stderr)
	}
	if !strings.Contains(stderr, "the answer to the status request "+req.Request[:12]+" from alice did not go") {
		t.Errorf("the failed send was not said:\n%s", stderr)
	}
	bob.plantJobs(t, alice.exportFingerprint(), 1)
	// Not before its backoff.
	bob.handleRound(t)
	if n := posts.Load(); n != 1 {
		t.Fatalf("%d posts before the backoff had passed; want the one", n)
	}
	moveClock(t, retryBackoff(1))
	bob.handleRound(t)
	if n := posts.Load(); n != 2 {
		t.Fatalf("%d posts; want two, the same envelope twice", n)
	}
	m, ans := statusAnswer(t, alice, req)
	if len(ans.Jobs) != 0 || m.Inner.Body.Text != "handle: no jobs" {
		t.Fatalf("the answer is not the list first sealed: %+v, %q", ans, m.Inner.Body.Text)
	}
	if e = bob.statusRecord(t).Requests[req.Request]; e.Outcome != statusAnswered || e.Reply != m.Inner.ID {
		t.Fatalf("the record: %+v; alice holds %s", e, m.Inner.ID)
	}
	if _, err := os.Stat(filepath.Join(bob.home, "handle", handleStatusDir, req.Request)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the kept seal of a recorded answer is still there")
	}
}

// A send that keeps failing is given up after the retries a reply has,
// and the request written down as failed.
func TestAStatusAnswerThatCannotBeSentIsGivenUp(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	req := alice.requestStatus(t)
	// A gateway that takes every fetch and refuses every post to a
	// mailbox, as a relay that is failing does.
	_, _, relays := bob.opened()
	target, err := url.Parse(relays[0].URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/v1/mailbox/") {
			http.Error(w, "fixture: the relay is failing", http.StatusBadGateway)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(gateway.Close)
	repointRelay(t, bob.user, gateway.URL)
	for i := 1; i <= defaultRetries; i++ {
		captureStderr(t, func() { bob.tryRun("handle", "run", "--once") })
		e := bob.statusRecord(t).Requests[req.Request]
		if e == nil || e.Failures != i {
			t.Fatalf("after %d rounds: %+v", i, e)
		}
		if want := map[bool]string{false: "", true: statusFailed}[i == defaultRetries]; e.Outcome != want {
			t.Fatalf("after %d failures the outcome is %q; want %q", i, e.Outcome, want)
		}
		moveClock(t, retryBackoff(i))
	}
}

// The admission's own withdrawal: a sender removed from the peers between
// the request and the pass is told nothing, and the request is settled.
func TestAStatusRequestFromASenderNoLongerAPeerIsNotAnswered(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	req := alice.requestStatus(t)
	bob.run("inbox")
	bob.run("peers", "rm", "alice")
	posts := losingGateway(t, bob.user, 0)
	bob.handleRound(t)
	if n := posts.Load(); n != 0 {
		t.Fatalf("%d posts for a request whose sender is no peer", n)
	}
	if e := bob.statusRecord(t).Requests[req.Request]; e == nil || e.Outcome != statusFailed || e.Reply != "" {
		t.Fatalf("the record: %+v", e)
	}
}

// What is not a status request is left alone, and what is not a peer's is
// never seen: a stranger's request sits in quarantine unanswered; a plain
// note on default and an ask on default are not requests; and with status off nothing is answered and
// nothing is written down.
func TestOnlyAPeersRequestOnDefaultIsAnswered(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	_, _, relays := bob.opened()
	mallory := newUser(t, "mallory", relays[0].URL)
	mallory.run("peers", "add", bob.exportLine())
	stranger := mallory.requestStatus(t)
	alice.run("send", "--to", "bob", "--type", "note", "--subject", jobstatus.RequestSubject, jobstatus.RequestSentence)
	alice.run("send", "--to", "bob", "--subject", "an ask on default", "x")
	posts := losingGateway(t, bob.user, 0)
	bob.handleRound(t)
	if n := posts.Load(); n != 0 {
		t.Fatalf("%d replies posted; nothing here is a peer's status request", n)
	}
	if rec := bob.statusRecord(t); len(rec.Requests) != 0 {
		t.Fatalf("the record holds %+v", rec.Requests)
	}
	if bob.stored(store.Quarantine, stranger.Request) == nil {
		t.Fatal("the stranger's request is not in quarantine")
	}

	bob.status = "off"
	bob.write(t)
	req := alice.requestStatus(t)
	bob.handleRound(t)
	if n := posts.Load(); n != 0 {
		t.Fatalf("%d replies posted with status off", n)
	}
	if _, err := os.Stat(filepath.Join(bob.home, "handle", handleStatusFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("status off wrote a record")
	}
	if out := bob.run("handle", "check"); !strings.Contains(out, "status off: status requests are left unanswered") {
		t.Errorf("check does not say status off:\n%s", out)
	}
	// Turned on again, the request that waited is answered.
	bob.status = ""
	bob.write(t)
	if out := bob.run("handle", "check"); !strings.Contains(out, "status on: a peer's status request on the default channel is answered") {
		t.Errorf("check does not say status on:\n%s", out)
	}
	bob.handleRound(t)
	statusAnswer(t, alice, req)
}

// The file's status is on, off or left out, and anything else is refused
// by name at check.
func TestHandleJSONStatusIsOnOrOff(t *testing.T) {
	_, bob := newHandler(t)
	for value, good := range map[string]bool{"on": true, "off": true, "": true, "On": false, "yes": false, "true": false} {
		bob.status = value
		bob.write(t)
		_, err := bob.tryRun("handle", "check")
		if good != (err == nil) {
			t.Errorf("status %q: %v", value, err)
		}
		if !good && (!strings.Contains(err.Error(), fmt.Sprintf(`status is %q; it is "on"`, value)) || exitCodeOf(err) != exitUsage) {
			t.Errorf("status %q refused as: %v", value, err)
		}
	}
}

// A request that names a reply channel is answered there, as any answer
// is.
func TestAStatusAnswerGoesToTheChannelTheAskerNamed(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	alice.run("channel", "create", "claude")
	req := alice.requestStatus(t, "--reply-channel", "claude")
	bob.handleRound(t)
	if m, _ := statusAnswer(t, alice, req); m.Channel != "claude" {
		t.Fatalf("the answer is under channel %q; want claude", m.Channel)
	}
	// And one whose channel is not there falls back, the list and the
	// sentence both in the one answer.
	req = alice.requestStatus(t, "--reply-channel", "ghost")
	bob.handleRound(t)
	m, ans := statusAnswer(t, alice, req)
	if m.Channel != "" || ans == nil || m.Inner.Body.Text != "handle: no jobs\n"+fallbackSentence("ghost", "no-such-channel") {
		t.Fatalf("the answer that fell back: channel %q, text %q", m.Channel, m.Inner.Body.Text)
	}
}

// A request that arrives while a job runs is answered while it runs, and
// says the job is running: the tick in the job loop fetches and answers,
// and the answer is recorded before the job ends.
func TestAStatusRequestIsAnsweredWhileAJobRuns(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	old := handleStatusPoll
	handleStatusPoll = 50 * time.Millisecond
	t.Cleanup(func() { handleStatusPoll = old })
	started := filepath.Join(t.TempDir(), "started")
	t.Setenv(handlerScript, "write:"+started+";sleep:4s;reply:done")
	job := alice.sendTo(t, "documents", "a long job", "x")
	asked := make(chan jobsJSON, 1)
	joined(t, func() {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(started); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		stdout, stderr, code := alice.inAnotherProcess("jobs", "--to", "bob", "--no-wait", "--json")
		var out jobsJSON
		if err := json.Unmarshal([]byte(stdout), &out); err != nil || code != 0 {
			t.Errorf("the request sent while the job ran: exit %d, %v\n%s%s", code, err, stdout, stderr)
		}
		asked <- out
	})
	bob.handleRound(t)
	req := <-asked
	ended := bob.ledger(t).Jobs[job.ID].Ended
	e := bob.statusRecord(t).Requests[req.Request]
	if e == nil || e.Outcome != statusAnswered {
		t.Fatalf("the request sent while the job ran: %+v", e)
	}
	_, ans := statusAnswer(t, alice, req)
	if len(ans.Jobs) != 1 || ans.Jobs[0].ID != job.ID || ans.Jobs[0].State != "running" || ans.Jobs[0].Attempt != 1 ||
		ans.Jobs[0].Started.IsZero() || !ans.Jobs[0].Ended.IsZero() {
		t.Fatalf("the answer sent while the job ran: %+v (the job ended %s)", ans.Jobs, ended)
	}
}

// The record is read strictly and refused by name, never replaced: a file
// that will not read, and each rule it breaks.
func TestAStatusRecordThatWillNotReadIsRefused(t *testing.T) {
	_, bob := newHandler(t)
	path := filepath.Join(bob.home, "handle", handleStatusFile)
	fp, id := strings.Repeat("a", 64), strings.Repeat("1", 32)
	entry := func(change string) string {
		e := map[string]any{"from": fp, "outcome": "answered", "at": "2026-12-20T09:00:00Z", "reply": strings.Repeat("2", 32),
			"failures": 0, "tried": "0001-01-01T00:00:00Z"}
		var m map[string]any
		json.Unmarshal([]byte(change), &m)
		for k, v := range m {
			e[k] = v
		}
		data, _ := json.Marshal(map[string]any{"v": 1, "requests": map[string]any{id: e}})
		return string(data)
	}
	for _, c := range []struct{ name, data, want string }{
		{"not JSON", `{`, "will not read"},
		{"a key it does not have", `{"v":1,"requests":{},"colour":"blue"}`, `unknown field "colour"`},
		{"another version", `{"v":2,"requests":{}}`, "is version 2"},
		{"a null entry", `{"v":1,"requests":{"` + id + `":null}}`, "has no entry under"},
		{"an id that is a path", `{"v":1,"requests":{"../../x":{"from":"` + fp + `","outcome":"superseded","at":"2026-12-20T09:00:00Z","reply":"","failures":0,"tried":"0001-01-01T00:00:00Z"}}}`, "which is not a message id"},
		{"a sender one short", entry(`{"from":"` + fp[:63] + `"}`), "which is not a fingerprint"},
		{"an outcome nobody writes", entry(`{"outcome":"ignored"}`), "which is not how a request ends"},
		{"a reply that is not an id", entry(`{"reply":"yes"}`), "which is not a message id"},
		{"answered with no reply", entry(`{"reply":""}`), "an answered request has a reply"},
		{"superseded with a reply", entry(`{"outcome":"superseded"}`), "an answered request has a reply"},
		{"failures -1", entry(`{"failures":-1}`), "which is not a count"},
	} {
		if err := os.WriteFile(path, []byte(c.data), 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		captureStderr(t, func() { _, err = bob.tryRun("handle", "run", "--once") })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want a refusal saying %q", c.name, err, c.want)
		}
		if after, _ := os.ReadFile(path); string(after) != c.data {
			t.Errorf("%s: the refused record was rewritten", c.name)
		}
	}
	if err := os.WriteFile(path, []byte(entry(`{}`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err, stderr := bob.handleRound(t); err != nil {
		t.Fatalf("a good record: %v\n%s", err, stderr)
	}
}

// auu jobs sends the request, waits for the host's answer and prints its
// lines; a reply on the thread from somebody else, or without the section,
// is not the answer; and with no answer in time it exits 3 saying why
// there may be none.
func TestJobsWaitsForTheHostsAnswer(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	t.Setenv(handlerScript, "reply:done")
	job := alice.sendTo(t, "documents", "a job", "x")
	bob.handleRound(t)

	done := make(chan struct{})
	joined(t, func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			bob.inAnotherProcess("handle", "run", "--once")
			time.Sleep(100 * time.Millisecond)
		}
	})
	out, err := alice.tryRun("jobs", "--to", "bob", "--timeout", "30s", "--interval", "5s")
	close(done)
	if err != nil {
		t.Fatalf("auu jobs: %v\n%s", err, out)
	}
	if !strings.HasPrefix(out, "handle: 1 job\n"+job.ID+` succeeded on "documents" attempt 1 arrived `) {
		t.Fatalf("auu jobs printed:\n%s", out)
	}
}

func TestJobsTimesOutWhenNobodyAnswers(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, _ := newHandler(t)
	var err error
	var out string
	captureStderr(t, func() {
		out, err = alice.tryRun("jobs", "--to", "bob", "--timeout", "1s", "--interval", "5s", "--json")
	})
	var got jobsJSON
	if jerr := json.Unmarshal([]byte(out), &got); jerr != nil || got.Answered || got.Request == "" || got.Jobs == nil {
		t.Fatalf("--json at the timeout: %v\n%s", jerr, out)
	}
	if exitCodeOf(err) != exitTimeout {
		t.Fatalf("exit %d, %v; want the timeout's", exitCodeOf(err), err)
	}
	stderr := captureStderr(t, func() { _, err = alice.tryRun("jobs", "--to", "bob", "--timeout", "1s", "--interval", "5s") })
	if exitCodeOf(err) != exitTimeout || !strings.Contains(stderr, "no answer from bob after 1s. A host answers status requests when it runs auu handle on v0.23.0 or later with status on") {
		t.Fatalf("the timeout: exit %d\n%s", exitCodeOf(err), stderr)
	}
}

// What counts as the answer: a reply to this request, from the host
// asked, whose section passes its rule, and nothing else.
func TestOnlyTheHostsReplyWithAGoodSectionIsTheAnswer(t *testing.T) {
	host, other := strings.Repeat("a", 64), strings.Repeat("b", 64)
	request := strings.Repeat("1", 32)
	good, err := jobstatus.AnswerSection(jobstatus.Answer{})
	if err != nil {
		t.Fatal(err)
	}
	make := func(change func(*store.Stored)) *store.Stored {
		m := storedReply(host, request)
		m.Inner.Sections = append(m.Inner.Sections, good)
		change(m)
		return m
	}
	if statusAnswerTo(make(func(*store.Stored) {}), request, host) == nil {
		t.Fatal("the host's reply with a good section is not taken for the answer")
	}
	for name, m := range map[string]*store.Stored{
		"from somebody else":      make(func(m *store.Stored) { m.Inner.From = other }),
		"in reply to another":     make(func(m *store.Stored) { m.Inner.Body.InReplyTo = strings.Repeat("9", 32) }),
		"with no section":         make(func(m *store.Stored) { m.Inner.Sections = nil }),
		"a section that is bad":   make(func(m *store.Stored) { m.Inner.Sections[0].Data = json.RawMessage(`{"jobs":[{"id":"../x"}],"more":0}`) }),
		"a critical section":      make(func(m *store.Stored) { m.Inner.Sections[0].Critical = true }),
		"a note with the section": make(func(m *store.Stored) { m.Inner.Body.Type = "note" }),
		"waiting for a newer auu": make(func(m *store.Stored) { m.Newer = "something" }),
	} {
		if statusAnswerTo(m, request, host) != nil {
			t.Errorf("%s: taken for the answer", name)
		}
	}
}

// storedReply is a reply from a sender to a request, as a record.
func storedReply(from, request string) *store.Stored {
	return &store.Stored{Inner: &envelope.Inner{
		ID: strings.Repeat("7", 32), From: from, To: strings.Repeat("c", 64),
		Body: message.Body{Type: message.TypeReply, Thread: strings.Repeat("8", 32), InReplyTo: request, Text: "x"},
	}}
}

// An ask and a request for its state that arrive together are answered
// with the ask as a job: the round takes its asks before it answers.
func TestAnAskAndItsStatusRequestArrivingTogetherAreAnsweredAsAJob(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	bob.run("handle", "pause", "import")
	job := alice.sendTo(t, "documents", "a job", "x")
	req := alice.requestStatus(t, job.ID)
	bob.handleRound(t)
	if _, ans := statusAnswer(t, alice, req); len(ans.Jobs) != 1 || ans.Jobs[0].State != "queued" {
		t.Fatalf("the answer: %+v; want the ask taken and queued", ans.Jobs)
	}
}

// sendRequestOn seals a status request from u to bob for a channel of
// bob's, which auu jobs never does: a request is default's.
func (u *user) sendRequestOn(t *testing.T, channel string) sentJSON {
	t.Helper()
	s, id, relays := u.opened()
	bob, err := s.Resolve("bob")
	if err != nil {
		t.Fatal(err)
	}
	sec, err := jobstatus.RequestSection(nil)
	if err != nil {
		t.Fatal(err)
	}
	u.t.Setenv("AUU_HOME", u.home)
	out, _, err := sendSealed(s, id, relays[0], bob, jobstatus.RequestBody(""), nil,
		sendMode{inline: true, channel: channel, extra: []wire.Section{sec}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A request on a channel that is not default is not a status request, and
// one its sender withdrew is not answered: each is left without a reply,
// the withdrawn one written down and the other not handle's at all.
func TestARequestOnAnotherChannelOrWithdrawnIsNotAnswered(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	elsewhere := alice.sendRequestOn(t, "images")
	older := alice.requestStatus(t)
	withdrawn := alice.requestStatus(t)
	bob.run("inbox")
	alice.run("withdraw", withdrawn.Request, "--yes")
	posts := losingGateway(t, bob.user, 0)
	bob.handleRound(t)
	rec := bob.statusRecord(t)
	if e := rec.Requests[elsewhere.ID]; e != nil {
		t.Fatalf("a request on images was taken: %+v", e)
	}
	if e := rec.Requests[withdrawn.Request]; e == nil || e.Outcome != statusSuperseded {
		t.Fatalf("the withdrawn request: %+v", e)
	}
	// The older one, not withdrawn, is the newest that stands, and is
	// answered: a withdrawal takes one request away and no other.
	if e := rec.Requests[older.Request]; e == nil || e.Outcome != statusAnswered {
		t.Fatalf("the request before the withdrawn one: %+v", e)
	}
	if n := posts.Load(); n != 1 {
		t.Fatalf("%d replies posted; want the one", n)
	}
}

// An ask that arrives while a job runs is fetched by the status tick, and
// is taken and run by the same round: the tick moved the relay's cursor
// past it, so nothing else would wake the service for it.
func TestAnAskFetchedByTheStatusTickIsTakenByTheRound(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	old := handleStatusPoll
	handleStatusPoll = 50 * time.Millisecond
	t.Cleanup(func() { handleStatusPoll = old })
	started := filepath.Join(t.TempDir(), "started")
	t.Setenv(handlerScript, "write:"+started+";sleep:3s")
	first := alice.sendTo(t, "documents", "a long job", "x")
	joined(t, func() {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(started); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		sendFromAnotherProcess(t, alice, "--channel", "documents", "--subject", "sent while it ran", "y")
	})
	bob.handleRound(t)
	led := bob.ledger(t)
	if len(led.Jobs) != 2 || led.Jobs[first.ID].State != jobSucceeded {
		t.Fatalf("the ledger after the round holds %d jobs; want the first and the ask sent while it ran", len(led.Jobs))
	}
	for id, job := range led.Jobs {
		if id != first.ID && job.State != jobSucceeded {
			t.Fatalf("the ask sent while the first ran is %s; want it taken and run by the same round", job.State)
		}
	}
}

// A sender who makes every answer to them fail is held to the same hour:
// a request whose answer was tried and did not go counts, whatever
// became of it, so sixty of those are a spent hour too.
func TestAnAnswerThatDidNotGoCountsAgainstTheHour(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	fp := alice.exportFingerprint()
	rec := bob.statusRecord(t)
	for i := 0; i < handleStatusPerHour; i++ {
		rec.Requests[fmt.Sprintf("%032x", 0x7000+i)] = &handleStatusEntry{From: fp, Outcome: statusSuperseded,
			At: handleNow(), Failures: 1, Tried: handleNow()}
	}
	if err := rec.save(); err != nil {
		t.Fatal(err)
	}
	req := alice.requestStatus(t)
	posts := losingGateway(t, bob.user, 0)
	bob.handleRound(t)
	if e := bob.statusRecord(t).Requests[req.Request]; e == nil || e.Outcome != statusOverBudget || posts.Load() != 0 {
		t.Fatalf("after sixty tries that did not go, the next request: %+v, %d posts", e, posts.Load())
	}
}

// An answer that fell back to default and whose send was lost is posted
// again from its kept seal: one reply, with the list and the sentence,
// and its section still the list.
func TestAStatusAnswerThatFellBackIsPostedAgainAsItWas(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	req := alice.requestStatus(t, "--reply-channel", "ghost")
	posts := losingGateway(t, bob.user, 2)
	bob.handleRound(t)
	bob.plantJobs(t, alice.exportFingerprint(), 1)
	moveClock(t, retryBackoff(1))
	bob.handleRound(t)
	if n := posts.Load(); n != 3 {
		t.Fatalf("%d posts; want three: ghost refused, default lost, default again", n)
	}
	m, ans := statusAnswer(t, alice, req)
	if len(ans.Jobs) != 0 || m.Inner.Body.Text != "handle: no jobs\n"+fallbackSentence("ghost", "no-such-channel") {
		t.Fatalf("the answer posted again: %+v, %q", ans, m.Inner.Body.Text)
	}
}

// A job the ledger has as removed after an operator's skip is told as
// removed, with no skipper, and a request about it is answered: an odd
// entry is never what ends the service.
func TestAJobSkippedThenRemovedIsToldAsRemoved(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	ids := bob.plantJobs(t, alice.exportFingerprint(), 2)
	led := bob.ledger(t)
	led.Jobs[ids[0]].State, led.Jobs[ids[0]].By = jobSkipped, skippedByOperator
	if err := led.save(); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]jobstatus.Job{
		ids[0]: {State: "skipped", By: "operator"},
		ids[1]: {State: "succeeded"},
	} {
		if got := statusOf(id, led.Jobs[id]); got.State != want.State || got.By != want.By {
			t.Errorf("%s: %+v", id[:8], got)
		}
	}
	removed := *led.Jobs[ids[0]]
	removed.State = jobRemoved
	if got := statusOf(ids[0], &removed); got.By != "" || got.State != "removed" {
		t.Fatalf("a job skipped and then removed is told as %+v", got)
	}
	if _, err := jobstatus.AnswerSection(jobstatus.Answer{Jobs: []jobstatus.Job{statusOf(ids[0], &removed)}}); err != nil {
		t.Fatalf("its answer does not pass the section's rule: %v", err)
	}
	req := alice.requestStatus(t)
	if _, err, stderr := bob.handleRound(t); err != nil {
		t.Fatalf("the round: %v\n%s", err, stderr)
	}
	statusAnswer(t, alice, req)
}

// A request settled by a run that stopped before it marked it read is
// tidied by the next pass and never answered again.
func TestASettledRequestLeftUnreadIsTidiedAndNotAnsweredAgain(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	req := alice.requestStatus(t)
	bob.run("inbox")
	rec := bob.statusRecord(t)
	rec.Requests[req.Request] = &handleStatusEntry{From: alice.exportFingerprint(), Outcome: statusAnswered,
		At: handleNow(), Reply: strings.Repeat("9", 32)}
	if err := rec.save(); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(bob.home, "handle", handleStatusDir, req.Request)
	if err := os.MkdirAll(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	posts := losingGateway(t, bob.user, 0)
	bob.handleRound(t)
	if n := posts.Load(); n != 0 {
		t.Fatalf("%d replies posted for a request already settled", n)
	}
	if m := bob.stored(store.Inbox, req.Request); !m.Read {
		t.Fatal("the settled request is still unread")
	}
	if _, err := os.Stat(kept); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("what was kept for a settled request is still there")
	}
}

// A host across a relay cannot answer, so auu jobs refuses the address
// before anything is sent.
func TestJobsRefusesAHostAcrossARelay(t *testing.T) {
	alice, _ := watchers(t, startRelay(t))
	_, err := alice.tryRun("jobs", "--to", "bar!bob", "--no-wait")
	if err == nil || exitCodeOf(err) != exitUsage || !strings.Contains(err.Error(), "cannot answer a status request across one yet") {
		t.Fatalf("auu jobs --to bar!bob: %v (exit %d)", err, exitCodeOf(err))
	}
	if sent, _ := alice.storeOf().List(store.Sent); len(sent) != 0 {
		t.Fatalf("the refused command sent %d messages", len(sent))
	}
}

// The same in the service, where the ask was once left: the long run
// takes and runs an ask that a status tick fetched while a job ran, with
// nothing else to wake it.
func TestTheLongRunTakesAnAskFetchedByTheStatusTick(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	old := handleStatusPoll
	handleStatusPoll = 50 * time.Millisecond
	t.Cleanup(func() { handleStatusPoll = old })
	started := filepath.Join(t.TempDir(), "started")
	marker := filepath.Join(t.TempDir(), "runs")
	t.Setenv(handlerScript, "write:"+started+";append:"+marker+";sleep:3s;reply:done")
	alice.sendTo(t, "documents", "long", "x")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	joined(t, func() {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(started); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		sendFromAnotherProcess(t, alice, "--channel", "documents", "--subject", "second", "run me")
	})
	quickWatch(t, func(poll int) {
		if data, err := os.ReadFile(marker); err == nil && strings.Count(string(data), "\n") == 2 {
			cancel()
		}
		if poll >= 1000 {
			cancel()
		}
	})
	if err := longHandle(t, bob, ctx); err != nil {
		t.Fatalf("the long run ended %v", err)
	}
	if n := strings.Count(readFile(t, marker), "\n"); n != 2 {
		t.Fatalf("the script ran %d times; the ask sent while the first job ran was never taken", n)
	}
}

// A request its owner removed from the inbox between the pass's listing
// and its settling is settled all the same, and the run goes on.
func TestARequestRemovedDuringThePassDoesNotEndTheRun(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	req := alice.requestStatus(t)
	bob.run("inbox")
	t.Setenv("AUU_HOME", bob.home)
	r, release, err := openHandleRun("", false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	m := bob.stored(store.Inbox, req.Request)
	if err := os.Remove(bob.inboxRecord(req.Request)); err != nil {
		t.Fatal(err)
	}
	if err := r.statusSettle(m, statusSuperseded, ""); err != nil {
		t.Fatalf("settling a request that has left the inbox: %v", err)
	}
	if e := bob.statusRecord(t).Requests[req.Request]; e == nil || e.Outcome != statusSuperseded {
		t.Fatalf("the record: %+v", e)
	}
}
