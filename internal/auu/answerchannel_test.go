package auu

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tropeforce7/agentuucp/internal/relay"
	"github.com/tropeforce7/agentuucp/internal/store"
)

// answersOn is every reply a user holds on a thread, as stored, so that a
// test can say which channel each was filed under.
func answersOn(t *testing.T, u *user, thread string) []*store.Stored {
	t.Helper()
	u.run("inbox")
	msgs, err := u.storeOf().List(store.Inbox)
	if err != nil {
		t.Fatal(err)
	}
	var out []*store.Stored
	for _, m := range msgs {
		if m.Inner.Body.Thread == thread && m.Inner.Body.Type == "reply" {
			out = append(out, m)
		}
	}
	return out
}

// oneAnswerOn is the one reply on a thread, and a failure when there is
// none or more than one.
func oneAnswerOn(t *testing.T, u *user, thread string) *store.Stored {
	t.Helper()
	got := answersOn(t, u, thread)
	if len(got) != 1 {
		t.Fatalf("%d replies on thread %s; want one", len(got), thread[:12])
	}
	return got[0]
}

// askOnChannel sends bob an ask from alice that names the channel of her
// own she wants the answer on, and returns bob's record of it.
func askOnChannel(t *testing.T, alice, bob *user, replyChannel, subject string, more ...string) *store.Stored {
	t.Helper()
	args := append([]string{"send", "--to", "bob", "--subject", subject, "--reply-channel", replyChannel}, more...)
	alice.run(append(args, "a question")...)
	bob.run("inbox")
	return recordOf(t, bob, store.Inbox, subject)
}

// askWith is ask with more flags, and sendToWith is sendTo with them.
func (u *user) askWith(t *testing.T, channel, subject string, flags ...string) sentJSON {
	t.Helper()
	return u.sendToWith(t, channel, subject, flags...)
}

func (u *user) sendToWith(t *testing.T, channel, subject string, flags ...string) sentJSON {
	t.Helper()
	args := append([]string{"send", "--to", "bob", "--channel", channel, "--subject", subject, "--json"}, flags...)
	var sent sentJSON
	if err := json.Unmarshal([]byte(u.run(append(args, "a question")...)), &sent); err != nil {
		t.Fatal(err)
	}
	return sent
}

const fallbackLine = "asked to be answered on channel"

// auu reply answers on the channel the asker named, without being told;
// --channel says otherwise and is obeyed; and a follow-up to your own
// message, which names your reply channel and not theirs, goes to their
// default as it always did.
func TestAReplyGoesToTheChannelTheAskerNamed(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := watchers(t, startRelay(t))
	alice.run("channel", "create", "claude")
	alice.run("channel", "create", "other")
	ask := askOnChannel(t, alice, bob, "claude", "where")

	// Alice's own follow-up before any answer: her ask names claude, which
	// is hers; bob has no such channel, and it reaches his default.
	_, stderr := withStderr(alice, "reply", ask.Inner.Body.Thread, "one more thing")
	if strings.Contains(stderr, fallbackLine) {
		t.Fatalf("a follow-up to her own message tried her own reply channel:\n%s", stderr)
	}
	bob.run("inbox")
	if more := recordOf(t, bob, store.Inbox, "where"); more == nil {
		t.Fatal("the follow-up did not arrive")
	}
	for _, m := range bob.inbox(t) {
		if m.Channel != "" {
			t.Fatalf("bob holds a message under channel %q; alice's own reply channel is not his", m.Channel)
		}
	}

	out, stderr := withStderr(bob, "reply", ask.Inner.ID, "an answer")
	if !strings.Contains(out, `to channel "claude"`) || strings.Contains(stderr, fallbackLine) {
		t.Fatalf("the reply's own account:\n%s%s", out, stderr)
	}
	if got := oneAnswerOn(t, alice, ask.Inner.Body.Thread); got.Channel != "claude" || got.Inner.Channel != "claude" {
		t.Fatalf("the answer is under channel %q, sealed for %q; want claude", got.Channel, got.Inner.Channel)
	}

	bob.run("reply", ask.Inner.ID, "--channel", "other", "a second answer")
	var other int
	for _, m := range answersOn(t, alice, ask.Inner.Body.Thread) {
		if m.Channel == "other" {
			other++
		}
	}
	if other != 1 {
		t.Fatalf("a reply with --channel other: %d under it; want the one", other)
	}
}

// Each refusal that is the channel's own sends the reply to the asker's
// default, with the person's words unchanged and one line on standard
// error saying so: a channel that was never there, one closed since, one
// that takes no streams, and one that takes nothing this large.
func TestAReplyFallsBackToDefaultWhenTheChannelRefusesIt(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	file := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(file, []byte("some notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		before func(alice *user)
		after  func(alice *user)
		reply  []string
	}{
		{"no such channel", func(*user) {}, func(*user) {}, nil},
		{"deleted since", func(a *user) { a.run("channel", "create", "claude") },
			func(a *user) { a.run("channel", "delete", "claude") }, nil},
		{"closed since", func(a *user) { a.run("channel", "create", "claude") },
			func(a *user) { a.run("channel", "close", "claude") }, nil},
		{"takes no streams", func(a *user) { a.run("channel", "create", "claude", "--no-streams") }, func(*user) {},
			[]string{"--stream", "--attach", file}},
		{"takes nothing this large", func(a *user) { a.run("channel", "create", "claude", "--max-bytes", "100") }, func(*user) {}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			alice, bob := watchers(t, startRelay(t))
			c.before(alice)
			ask := askOnChannel(t, alice, bob, "claude", "where")
			c.after(alice)
			args := append([]string{"reply", ask.Inner.ID}, c.reply...)
			out, stderr := withStderr(bob, append(args, "the answer as written")...)
			want := `alice asked to be answered on channel "claude", and the relay would not take the reply there; it went to their default channel`
			if strings.Count(stderr, want) != 1 {
				t.Fatalf("standard error does not say the fallback once:\n%s", stderr)
			}
			if strings.Contains(out, "to channel") {
				t.Errorf("the sent line names a channel for a reply that went to default:\n%s", out)
			}
			got := oneAnswerOn(t, alice, ask.Inner.Body.Thread)
			if got.Channel != "" || got.Inner.Channel != "" || got.Inner.Body.Text != "the answer as written" {
				t.Fatalf("the answer: channel %q, sealed for %q, text %q", got.Channel, got.Inner.Channel, got.Inner.Body.Text)
			}
			if sent, err := bob.storeOf().List(store.Sent); err != nil || len(sent) != 1 {
				t.Fatalf("bob's sent box holds %d, %v; want the one reply that went", len(sent), err)
			}
		})
	}
}

// What does not fall back: a channel the person named with --channel,
// whose refusal is theirs to read; and a refusal that is not the
// channel's, a full mailbox, which default would meet as well.
func TestAReplyDoesNotFallBackForAnotherRefusal(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	t.Run("--channel", func(t *testing.T) {
		alice, bob := watchers(t, startRelay(t))
		ask := askOnChannel(t, alice, bob, "claude", "where")
		out, err := bob.tryRun("reply", ask.Inner.ID, "--channel", "ghost", "an answer")
		if err == nil || exitCodeOf(err) != exitTransport || !strings.Contains(err.Error(), "has the one channel, default; drop --channel") {
			t.Fatalf("a reply to a channel named by hand that is not there: %v (exit %d)\n%s", err, exitCodeOf(err), out)
		}
		if got := answersOn(t, alice, ask.Inner.Body.Thread); len(got) != 0 {
			t.Fatalf("alice holds %d replies to a refused reply", len(got))
		}
	})
	t.Run("a full mailbox", func(t *testing.T) {
		limits := relay.DefaultLimits()
		limits.MailboxMaxMessages = 1
		alice, bob := watchers(t, startRelayWith(t, limits))
		alice.run("channel", "create", "claude")
		ask := askOnChannel(t, alice, bob, "claude", "where")
		bob.run("send", "--to", "alice", "--subject", "fills it", "x")
		posts := losingGateway(t, bob, 0)
		var err error
		stderr := captureStderr(t, func() { _, err = bob.tryRun("reply", ask.Inner.ID, "an answer") })
		if err == nil || exitCodeOf(err) != exitTransport {
			t.Fatalf("a reply to a full mailbox: %v (exit %d)", err, exitCodeOf(err))
		}
		if strings.Contains(stderr, fallbackLine) {
			t.Fatalf("a full mailbox was taken for the channel's refusal:\n%s", stderr)
		}
		if n := posts.Load(); n != 1 {
			t.Fatalf("%d posts to alice's mailbox for the one reply; a second is a fallback tried", n)
		}
		if got := answersOn(t, alice, ask.Inner.Body.Thread); len(got) != 0 {
			t.Fatalf("alice holds %d replies after a full mailbox", len(got))
		}
	})
}

// A reply that goes back by a path of relays names the channel and does
// not fall back: the channel is the last hop's to check, and the first
// hop takes the reply as it takes any.
func TestAReplyByAPathNamesTheChannelAndDoesNotFallBack(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	pair := peerTwoRelays(t)
	pair.alice.run("send", "--to", "beta!bob", "--subject", "across", "--reply-channel", "ghost", "a question")
	waitForInbox(t, pair.bob, 1)
	ask := recordOf(t, pair.bob, store.Inbox, "across")
	if got := replyChannelOf(ask); got != "ghost" {
		t.Fatalf("the ask crossed a relay asking for %q; want ghost", got)
	}
	_, stderr := withStderr(pair.bob, "reply", ask.Inner.ID, "an answer")
	if strings.Contains(stderr, fallbackLine) {
		t.Fatalf("a reply by a path fell back:\n%s", stderr)
	}
	sent, err := pair.bob.storeOf().List(store.Sent)
	if err != nil || len(sent) != 1 || sent[0].Channel != "ghost" || sent[0].Path == "" {
		t.Fatalf("bob's record of the reply: %+v, %v; want it sent by a path to channel ghost", sent, err)
	}
}

// losingGateway stands in front of a user's relay and loses the relay's
// answer to the nth post to a mailbox, the post itself going through.
func losingGateway(t *testing.T, u *user, nth int64) *atomic.Int64 {
	t.Helper()
	var posts atomic.Int64
	_, _, relays := u.opened()
	target, err := url.Parse(relays[0].URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/v1/mailbox/") && posts.Add(1) == nth {
			proxy.ServeHTTP(httptest.NewRecorder(), r)
			http.Error(w, "fixture: the answer was lost", http.StatusBadGateway)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(gateway.Close)
	repointRelay(t, u, gateway.URL)
	return &posts
}

// serve answers on the channel the asker named, and its own answer names
// no reply channel whatever serve's environment says.
func TestServeAnswersOnTheChannelTheAskerNamed(t *testing.T) {
	alice, bob := newExpert(t, modeReadOnly)
	alice.run("channel", "create", "claude")
	t.Setenv(replyChannelEnv, "")
	sent := alice.askWith(t, "jostle", "where is the parser?", "--reply-channel", "claude")
	t.Setenv(replyChannelEnv, "codex")
	if report := bob.round(t); len(report.Answered) != 1 || len(report.Failed) != 0 {
		t.Fatalf("the round: %+v", report)
	}
	t.Setenv(replyChannelEnv, "")
	got := oneAnswerOn(t, alice, sent.Thread)
	if got.Channel != "claude" || got.Inner.Body.Text != "the expert has spoken" {
		t.Fatalf("the answer: channel %q, text %q", got.Channel, got.Inner.Body.Text)
	}
	if len(got.Inner.Sections) != 0 {
		t.Fatalf("serve's answer carries sections with %s set in its environment: %+v", replyChannelEnv, got.Inner.Sections)
	}
}

// serve's answer to a channel that will not take it goes to the asker's
// default and says so after the handler's words. The fallback is written
// down before the send to default, so when the relay's answer to that
// send is lost, the next round posts the same envelope to default again
// and the asker holds one reply.
func TestServeFallsBackToDefaultOnceAndSaysSo(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newExpert(t, modeReadOnly)
	alice.run("channel", "create", "claude")
	sent := alice.askWith(t, "jostle", "where is the parser?", "--reply-channel", "claude")
	alice.run("channel", "close", "claude")

	// The first post, to claude, is refused by the relay; the second, to
	// default, goes through with its answer lost.
	posts := losingGateway(t, bob.user, 2)
	captureStderr(t, func() { bob.tryRun("serve", "--once") })
	if entry := bob.ledgerOf(t).Messages[sent.ID]; entry == nil || entry.Reply != "" {
		t.Fatalf("after the lost answer the ledger has %+v; want the ask unanswered", entry)
	}
	mark := defaultedFile(sealedFile(filepath.Join(bob.home, "serve", "kept", sent.Thread), sent.ID))
	if got := readFile(t, mark); got != "channel-closed" {
		t.Fatalf("the fallback's mark holds %q", got)
	}
	if report := bob.round(t); len(report.Answered) != 1 {
		t.Fatalf("the round after: %+v", report)
	}
	if n := posts.Load(); n != 3 {
		t.Errorf("%d posts to alice's mailbox; want three: claude refused, default lost, default again", n)
	}
	got := oneAnswerOn(t, alice, sent.Thread)
	want := "the expert has spoken\n\nThis answer is on your default channel: you asked for it on \"claude\", and that channel is not open."
	if got.Channel != "" || got.Inner.Body.Text != want {
		t.Fatalf("the answer: channel %q, text %q", got.Channel, got.Inner.Body.Text)
	}
	if entry := bob.ledgerOf(t).Messages[sent.ID]; entry == nil || entry.Reply != got.Inner.ID {
		t.Fatalf("the ledger names reply %+v; alice holds %s", entry, got.Inner.ID)
	}
}

// handle answers on the channel the asker named; the script is told
// nothing of it, in its environment or in message.json.
func TestHandleAnswersOnTheChannelTheAskerNamed(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	alice.run("channel", "create", "claude")
	seen := filepath.Join(t.TempDir(), "env")
	t.Setenv(handlerScript, "environ:"+seen+";reply:done")
	sent := alice.sendToWith(t, "documents", "a job", "--reply-channel", "claude")
	if report, err, stderr := bob.handleRound(t); err != nil || len(report.Jobs) != 1 {
		t.Fatalf("the round: %+v, %v\n%s", report, err, stderr)
	}
	got := oneAnswerOn(t, alice, sent.Thread)
	if got.Channel != "claude" || got.Inner.Body.Text != "handle: succeeded (exit 0, attempt 1 of 1)\n\ndone" {
		t.Fatalf("the answer: channel %q, text %q", got.Channel, got.Inner.Body.Text)
	}
	if len(got.Inner.Sections) != 0 {
		t.Fatalf("handle's answer carries sections: %+v", got.Inner.Sections)
	}
	// The variable is in the script's environment as the test's own
	// process has it, empty, and nothing in it has the asker's name for
	// its value.
	for _, kv := range strings.Split(readFile(t, seen), "\n") {
		if strings.HasSuffix(kv, "=claude") {
			t.Fatalf("the script's environment names the asker's reply channel: %s", kv)
		}
	}
	// And message.json has no key for it: the script reads what the type
	// writes, every key always.
	doc, err := json.Marshal(handleMessage{})
	if err != nil || strings.Contains(string(doc), "reply_channel") || strings.Contains(string(doc), "sections") {
		t.Fatalf("message.json has a key for the reply channel: %s, %v", doc, err)
	}
}

// handle's answer to a channel that will not take it goes to the asker's
// default with a line of handle's own after the script's words, once: the
// send to default whose answer is lost is posted again as the same
// envelope, and the script is not run again.
func TestHandleFallsBackToDefaultOnceAndSaysSo(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newHandler(t)
	runs := filepath.Join(t.TempDir(), "runs")
	t.Setenv(handlerScript, "append:"+runs+";reply:done")
	sent := alice.sendToWith(t, "documents", "a job", "--reply-channel", "ghost")

	posts := losingGateway(t, bob.user, 2)
	bob.handleRound(t)
	job := bob.ledger(t).Jobs[sent.ID]
	if job.State != jobSucceeded || job.Reply != "" || job.ReplyFailures != 1 {
		t.Fatalf("after the lost answer the job is %+v", job)
	}
	mark := defaultedFile(sealedFile(bob.keptDir("import", sent.ID), sent.ID))
	if got := readFile(t, mark); got != "no-such-channel" {
		t.Fatalf("the fallback's mark holds %q", got)
	}
	moveClock(t, retryBackoff(1))
	bob.handleRound(t)
	if n := posts.Load(); n != 3 {
		t.Errorf("%d posts to alice's mailbox; want three: ghost refused, default lost, default again", n)
	}
	got := oneAnswerOn(t, alice, sent.Thread)
	want := "handle: succeeded (exit 0, attempt 1 of 1)\n\ndone\n" +
		"This answer is on your default channel: you asked for it on \"ghost\", and there is no such channel."
	if got.Channel != "" || got.Inner.Body.Text != want {
		t.Fatalf("the answer: channel %q, text %q", got.Channel, got.Inner.Body.Text)
	}
	if job = bob.ledger(t).Jobs[sent.ID]; job.Reply != got.Inner.ID {
		t.Fatalf("the ledger names reply %q; alice holds %s", job.Reply, got.Inner.ID)
	}
	if n := strings.Count(readFile(t, runs), "\n"); n != 1 {
		t.Fatalf("the script ran %d times", n)
	}
}

// A mark that holds anything but a code is still the fallback's mark: the
// answer goes to default, in the words for a refusal with no code.
func TestAFallbackMarkWithNoCodeIsStillAMark(t *testing.T) {
	dir := t.TempDir()
	sealed := filepath.Join(dir, "sealed-x.json")
	if marked, code, err := defaulted(sealed); marked || code != "" || err != nil {
		t.Fatalf("no mark: %v, %q, %v", marked, code, err)
	}
	if marked, code, err := defaulted(""); marked || code != "" || err != nil {
		t.Fatalf("a send that keeps no seal: %v, %q, %v", marked, code, err)
	}
	for content, want := range map[string]string{
		"no-such-channel":  "no-such-channel",
		"channel-closed":   "channel-closed",
		"channel-streams":  "channel-streams",
		"channel-size":     "channel-size",
		"":                 "",
		"mailbox-full":     "",
		"channel-closed\n": "",
		"channel-size" + strings.Repeat(" ", 1<<16): "",
	} {
		if err := os.WriteFile(defaultedFile(sealed), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if marked, code, err := defaulted(sealed); !marked || code != want || err != nil {
			t.Errorf("a mark of %d bytes beginning %.20q: %v, %q, %v; want marked with code %q", len(content), content, marked, code, err, want)
		}
	}
	if got := fallbackSentence("claude", ""); got != `This answer is on your default channel: you asked for it on "claude", and that channel would not take it.` {
		t.Errorf("the sentence for a mark with no code: %s", got)
	}
}

// An answer whose send to the asker's channel may already be on the relay
// is not sent to default as well. The first post is stored and its answer
// lost; the asker closes the channel; the next round's post of the same
// envelope is refused for the channel, which the relay judges before it
// asks whether it holds the envelope. The refusal is then the answer's
// failure and nothing goes to default: the asker holds the one answer, on
// the channel.
func TestAnAnswerThatMayBeOnTheChannelDoesNotFallBack(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newExpert(t, modeReadOnly)
	alice.run("channel", "create", "claude")
	sent := alice.askWith(t, "jostle", "where is the parser?", "--reply-channel", "claude")
	posts := losingGateway(t, bob.user, 1)
	captureStderr(t, func() { bob.tryRun("serve", "--once") })
	alice.run("channel", "close", "claude")
	captureStderr(t, func() { bob.tryRun("serve", "--once") })
	if n := posts.Load(); n != 2 {
		t.Errorf("%d posts to alice's mailbox; want two, both to claude, and none to default", n)
	}
	mark := defaultedFile(sealedFile(filepath.Join(bob.home, "serve", "kept", sent.Thread), sent.ID))
	if _, err := os.Lstat(mark); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a fallback was written down for an answer that may be on the channel: %v", err)
	}
	got := oneAnswerOn(t, alice, sent.Thread)
	if got.Channel != "claude" || got.Inner.Body.Text != "the expert has spoken" {
		t.Fatalf("the one answer: channel %q, text %q", got.Channel, got.Inner.Body.Text)
	}
	if entry := bob.ledgerOf(t).Messages[sent.ID]; entry == nil || entry.Reply != "" || entry.Failures != 2 {
		t.Fatalf("the ledger: %+v; want the answer failed twice and not recorded as sent", entry)
	}
}

// serve's telling of an ask on a channel it does not serve is an answer
// too: it goes to the channel the asker named, and when that channel will
// not take it, to default with the sentence once, however many times the
// kept envelope is posted.
func TestServeTellsAnUnservedAskOnTheChannelTheAskerNamed(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := newExpert(t, modeReadOnly)
	bob.withAlpha(t)
	alice.run("channel", "create", "claude")
	var first sentJSON
	if err := json.Unmarshal([]byte(alice.run("send", "--to", "bob", "--subject", "where is it",
		"--reply-channel", "claude", "--json", "the question")), &first); err != nil {
		t.Fatal(err)
	}
	if report := bob.round(t); len(report.Unserved) != 1 {
		t.Fatalf("the round told %+v", report.Unserved)
	}
	if got := oneAnswerOn(t, alice, first.Thread); got.Channel != "claude" || got.Inner.Body.Text != unservedSays("") {
		t.Fatalf("the telling: channel %q, text %q", got.Channel, got.Inner.Body.Text)
	}

	var second sentJSON
	if err := json.Unmarshal([]byte(alice.run("send", "--to", "bob", "--subject", "and this",
		"--reply-channel", "claude", "--json", "another")), &second); err != nil {
		t.Fatal(err)
	}
	alice.run("channel", "close", "claude")
	posts := losingGateway(t, bob.user, 2)
	captureStderr(t, func() { bob.tryRun("serve", "--once") })
	if report := bob.round(t); len(report.Unserved) != 1 {
		t.Fatalf("the round after the lost answer told %+v", report.Unserved)
	}
	if n := posts.Load(); n != 3 {
		t.Errorf("%d posts to alice's mailbox; want three: claude refused, default lost, default again", n)
	}
	want := unservedSays("") + "\n\nThis answer is on your default channel: you asked for it on \"claude\", and that channel is not open."
	if got := oneAnswerOn(t, alice, second.Thread); got.Channel != "" || got.Inner.Body.Text != want {
		t.Fatalf("the telling that fell back: channel %q, text %q", got.Channel, got.Inner.Body.Text)
	}
}

// The name is the asker's and nobody else's: a reply --all that comes down
// to one person who is not the message's sender, the other recipient of a
// message you sent yourself a copy of, goes to that person's default and
// never to a channel of theirs that has your reply channel's name.
func TestAReplyToSomebodyElseDoesNotUseTheSendersReplyChannel(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := watchers(t, startRelay(t))
	alice.run("channel", "create", "claude")
	bob.run("channel", "create", "claude")
	alice.run("send", "--to", "self,bob", "--subject", "to us both", "--reply-channel", "claude", "x")
	alice.run("inbox")
	own := recordOf(t, alice, store.Inbox, "to us both")
	if replyChannelOf(own) != "claude" {
		t.Fatalf("alice's own copy names %q", replyChannelOf(own))
	}
	_, stderr := withStderr(alice, "reply", "--all", own.Inner.ID, "and another thing")
	if strings.Contains(stderr, fallbackLine) {
		t.Fatalf("the reply tried a reply channel that is not its recipient's:\n%s", stderr)
	}
	bob.run("inbox")
	for _, m := range bob.inbox(t) {
		if m.Inner.Body.Type == "reply" && m.Channel != "" {
			t.Fatalf("bob holds alice's reply under his channel %q; her reply channel is not his", m.Channel)
		}
	}
}
