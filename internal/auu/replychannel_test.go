package auu

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tropeforce7/agentuucp/internal/store"
	"github.com/tropeforce7/agentuucp/internal/stream"
)

// storeOf opens a user's home, for the assertions about what is in a box.
func (u *user) storeOf() *store.Store {
	u.t.Helper()
	s, err := store.Open(u.home)
	if err != nil {
		u.t.Fatal(err)
	}
	return s
}

// readJSONOf is 'auu read ID --json' for a user.
func readJSONOf(t *testing.T, u *user, id string) messageJSON {
	t.Helper()
	var out messageJSON
	if err := json.Unmarshal([]byte(u.run("read", id, "--json")), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// A message sent with --reply-channel carries the name under its
// signature: the receiver's record has it, read says it and --json carries
// it, in the listing too, and the sender's own record has it; a message
// sent without one has none anywhere, and its JSON has no such key.
func TestSendCarriesTheReplyChannel(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := watchers(t, startRelay(t))
	alice.run("send", "--to", "bob", "--subject", "with one", "--reply-channel", "claude", "x")
	alice.run("send", "--to", "bob", "--subject", "with none", "y")

	var inbox inboxJSON
	if err := json.Unmarshal([]byte(bob.run("inbox", "--json")), &inbox); err != nil {
		t.Fatal(err)
	}
	listed := map[string]string{}
	for _, m := range inbox.Messages {
		listed[m.Subject] = m.ReplyChannel
	}
	if listed["with one"] != "claude" || listed["with none"] != "" {
		t.Fatalf("the listing's reply channels: %v", listed)
	}
	with, without := recordOf(t, bob, store.Inbox, "with one"), recordOf(t, bob, store.Inbox, "with none")
	if got := replyChannelOf(with); got != "claude" {
		t.Fatalf("bob's record asks to be answered on %q; want claude", got)
	}
	if len(without.Inner.Sections) != 0 {
		t.Fatalf("a message sent with no reply channel carries sections: %+v", without.Inner.Sections)
	}
	if got := readJSONOf(t, bob, with.Inner.ID); got.ReplyChannel != "claude" || got.Channel != "default" {
		t.Errorf("read --json: reply_channel %q, channel %q", got.ReplyChannel, got.Channel)
	}
	if plain := bob.run("read", with.Inner.ID); !strings.Contains(plain, "\nreply to channel: claude\n") {
		t.Errorf("read does not say where to answer:\n%s", plain)
	}
	if raw := bob.run("read", without.Inner.ID, "--json"); strings.Contains(raw, "reply_channel") {
		t.Errorf("read --json of a message with none carries the key:\n%s", raw)
	}
	if plain := bob.run("read", without.Inner.ID); strings.Contains(plain, "reply to channel") {
		t.Errorf("read of a message with none says a reply channel:\n%s", plain)
	}
	if got := replyChannelOf(recordOf(t, alice, store.Sent, "with one")); got != "claude" {
		t.Errorf("alice's own record of what she sent asks for %q; want claude", got)
	}
}

// The flag wins over the variable, the variable is read when the flag is
// not given, and default in either is no reply channel, so the flag can
// say default over a variable that names one.
func TestTheReplyChannelIsTheFlagThenTheVariable(t *testing.T) {
	alice, bob := watchers(t, startRelay(t))
	for _, c := range []struct {
		name, env string
		flag      []string
		want      string
	}{
		{"neither", "", nil, ""},
		{"the variable alone", "codex", nil, "codex"},
		{"the flag alone", "", []string{"--reply-channel", "claude"}, "claude"},
		{"both", "codex", []string{"--reply-channel", "claude"}, "claude"},
		{"the flag says default over the variable", "codex", []string{"--reply-channel", "default"}, ""},
		{"the variable says default", "default", nil, ""},
		{"the flag given empty reads the variable", "codex", []string{"--reply-channel", ""}, "codex"},
	} {
		t.Setenv(replyChannelEnv, c.env)
		args := append([]string{"send", "--to", "bob", "--subject", c.name}, c.flag...)
		alice.run(append(args, "x")...)
		bob.run("inbox")
		if got := replyChannelOf(recordOf(t, bob, store.Inbox, c.name)); got != c.want {
			t.Errorf("%s: answered on %q; want %q", c.name, got, c.want)
		}
	}
}

// A name that is no channel's is refused before anything is sealed, by
// the flag's name or the variable's, at the usage exit, and nothing is in
// the sent box or on the relay.
func TestAReplyChannelThatIsNoNameIsRefusedBeforeAnythingIsSealed(t *testing.T) {
	alice, bob := watchers(t, startRelay(t))
	for _, c := range []struct {
		name, env string
		flag      []string
		want      string
	}{
		{"a slash in the flag", "", []string{"--reply-channel", "a/b"}, `--reply-channel "a/b": name contains "/"`},
		{"too long in the flag", "", []string{"--reply-channel", strings.Repeat("a", 65)}, "--reply-channel"},
		{"a slash in the variable", "../x", nil, replyChannelEnv + ` "../x": name contains "/"`},
		{"an ESC in the variable", "a\x1bb", nil, replyChannelEnv},
		{"too long in the variable", strings.Repeat("a", 65), nil, "name is 65 bytes; at most 64"},
	} {
		t.Setenv(replyChannelEnv, c.env)
		for _, cmd := range [][]string{{"send", "--to", "bob", "--subject", "s"}, {"reply", strings.Repeat("0", 32)}} {
			args := append(append([]string{}, cmd...), c.flag...)
			out, err := alice.tryRun(append(args, "x")...)
			if err == nil || !strings.Contains(err.Error(), c.want) || exitCodeOf(err) != exitUsage {
				t.Errorf("%s, %s: %v (exit %d)\n%s; want a usage refusal saying %q", c.name, cmd[0], err, exitCodeOf(err), out, c.want)
			}
		}
	}
	t.Setenv(replyChannelEnv, "")
	if sent, err := alice.storeOf().List(store.Sent); err != nil || len(sent) != 0 {
		t.Fatalf("the sent box after the refusals: %d, %v", len(sent), err)
	}
	var inbox inboxJSON
	if err := json.Unmarshal([]byte(bob.run("inbox", "--json")), &inbox); err != nil || len(inbox.Messages) != 0 {
		t.Fatalf("bob was sent %d messages by the refused commands, %v", len(inbox.Messages), err)
	}
}

// A message that becomes a stream carries the name in its manifest, so
// the receiver's record has it, and the sender's record, written from the
// outbox once the upload is done, has it too.
func TestAStreamCarriesTheReplyChannel(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := watchers(t, startRelay(t))
	file := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(file, []byte("some notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var sent sentJSON
	out := alice.run("send", "--to", "bob", "--subject", "a stream", "--stream", "--attach", file,
		"--reply-channel", "claude", "--json", "x")
	if err := json.Unmarshal([]byte(out), &sent); err != nil || sent.Kind != "stream" {
		t.Fatalf("the send: %v\n%s", err, out)
	}
	bob.run("inbox")
	got := bob.stored(store.Inbox, sent.ID)
	if got == nil || !got.Streamed || replyChannelOf(got) != "claude" {
		t.Fatalf("bob's record of the stream: %+v", got)
	}
	if own := alice.stored(store.Sent, sent.ID); own == nil || replyChannelOf(own) != "claude" {
		t.Fatalf("alice's own record of the stream she sent: %+v", own)
	}
	if plain := bob.run("read", sent.ID); !strings.Contains(plain, "\nreply to channel: claude\n") {
		t.Errorf("read of the stream does not say where to answer:\n%s", plain)
	}
}

// A message to several carries the one name on every copy, as an envelope
// and as a stream, and in the sender's one record of it.
func TestAMessageToSeveralCarriesTheReplyChannelOnEveryCopy(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	us := peersOn(t, startRelay(t), "alice", "bob", "carol")
	file := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(file, []byte("some notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, form := range [][]string{nil, {"--stream", "--attach", file}} {
		subject := "to several " + strings.Join(form, " ")
		args := append([]string{"send", "--to", "bob,carol", "--subject", subject, "--reply-channel", "claude"}, form...)
		us[0].run(append(args, "x")...)
		for _, reader := range us[1:] {
			reader.run("inbox")
			if got := replyChannelOf(recordOf(t, reader, store.Inbox, subject)); got != "claude" {
				t.Errorf("%s: a copy asks to be answered on %q; want claude", subject, got)
			}
		}
		if got := replyChannelOf(recordOf(t, us[0], store.Sent, subject)); got != "claude" {
			t.Errorf("%s: the sender's record asks for %q; want claude", subject, got)
		}
	}
}

// A reply carries its own sender's reply channel when given one, so that
// a conversation between two agents each on a channel of their own stays
// on both; and --resume, which seals nothing, takes no --reply-channel.
func TestAReplyCarriesItsOwnReplyChannel(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := watchers(t, startRelay(t))
	alice.run("send", "--to", "bob", "--subject", "a question", "x")
	bob.run("inbox")
	ask := recordOf(t, bob, store.Inbox, "a question")
	bob.run("reply", ask.Inner.ID, "--reply-channel", "codex", "an answer")
	alice.run("inbox")
	var answer *store.Stored
	msgs, err := alice.storeOf().List(store.Inbox)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if m.Inner.Body.InReplyTo == ask.Inner.ID {
			answer = m
		}
	}
	if answer == nil || replyChannelOf(answer) != "codex" {
		t.Fatalf("alice's record of bob's reply: %+v", answer)
	}
	if _, err := alice.tryRun("send", "--resume", "--reply-channel", "claude"); err == nil ||
		!strings.Contains(err.Error(), "--resume finishes what is already sealed") {
		t.Fatalf("send --resume --reply-channel: %v", err)
	}
}

// A saved record whose section breaks the rule, as a release before this
// one could have kept under the same name, reads as a message with no
// reply channel: read says none and --json has no key.
func TestASavedRecordWithABrokenReplyChannelReadsAsNone(t *testing.T) {
	t.Setenv(replyChannelEnv, "")
	alice, bob := watchers(t, startRelay(t))
	alice.run("send", "--to", "bob", "--subject", "kept", "--reply-channel", "claude", "x")
	bob.run("inbox")
	m := recordOf(t, bob, store.Inbox, "kept")
	for _, data := range []string{`{"channel":"../../etc"}`, `{"channel":"default"}`, `"claude"`, `{"channel":"claude","x":1}`} {
		m.Inner.Sections[0].Data = json.RawMessage(data)
		if err := bob.storeOf().Save(store.Inbox, m); err != nil {
			t.Fatalf("saving the record with %s: %v", data, err)
		}
		if got := readJSONOf(t, bob, m.Inner.ID); got.ReplyChannel != "" {
			t.Errorf("%s: read --json says reply_channel %q", data, got.ReplyChannel)
		}
		if plain := bob.run("read", m.Inner.ID); strings.Contains(plain, "reply to channel") {
			t.Errorf("%s: read says a reply channel:\n%s", data, plain)
		}
	}
}

// The outbox record of a stream to one keeps the reply channel's name for
// the sent record, and the record is held to the section's rule where it
// is read: a name that is no channel's, default written out and a name
// one byte over are each a record this program did not write, and so is a
// name on a withdrawal note's record, which carries none.
func TestAnOutboxRecordsReplyChannelIsHeldToTheRule(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outboxDir(s), 0o700); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("b", 32)
	if err := os.WriteFile(streamPath(s, id), []byte("sealed"), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(change func(*pending)) {
		t.Helper()
		p := pending{MessageID: id, To: strings.Repeat("c", 64), Relay: "relay", Started: time.Now(),
			Body: pendingBody(id), ChunkSize: stream.DefaultChunkSize}
		change(&p)
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pendingPath(s, id), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, good := range []string{"", "claude", strings.Repeat("a", 64)} {
		write(func(p *pending) { p.ReplyChannel = good })
		waiting, broken, err := listPending(s)
		if err != nil || len(waiting) != 1 || len(broken) != 0 || waiting[0].ReplyChannel != good {
			t.Errorf("reply channel %q: waiting %d, broken %v, %v; want the record read with it", good, len(waiting), broken, err)
		}
	}
	for _, bad := range []string{"default", "a/b", "..", "a\x1bb", strings.Repeat("a", 65)} {
		write(func(p *pending) { p.ReplyChannel = bad })
		if waiting, broken, err := listPending(s); err != nil || len(waiting) != 0 || len(broken) != 1 {
			t.Errorf("reply channel %q: waiting %d, broken %v, %v; want the record broken", bad, len(waiting), broken, err)
		}
	}
	// A copy of a message to several keeps its sections in the message's
	// one sent record, so a name on a copy's record was not written here.
	// The copy is written as a copy is, under its message's id and its
	// recipient's short fingerprint, and read without the name first, so
	// that the name alone is what breaks it.
	if err := os.Remove(pendingPath(s, id)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(streamPath(s, id)); err != nil {
		t.Fatal(err)
	}
	stem := copyStem(id, strings.Repeat("c", 64))
	if err := os.WriteFile(streamPath(s, stem), []byte("sealed"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, wantRead := range map[string]bool{"": true, "claude": false} {
		p := pending{MessageID: id, To: strings.Repeat("c", 64), Relay: "relay", Started: time.Now(),
			Body: pendingBody(id), ChunkSize: stream.DefaultChunkSize, RecipientCount: 2, ReplyChannel: name}
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pendingPath(s, stem), data, 0o600); err != nil {
			t.Fatal(err)
		}
		waiting, broken, err := listPending(s)
		if read := err == nil && len(waiting) == 1 && len(broken) == 0; read != wantRead {
			t.Errorf("a copy's record with reply channel %q: waiting %d, broken %v, %v; want read %v", name, len(waiting), broken, err, wantRead)
		}
	}
	if err := os.Remove(pendingPath(s, stem)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(streamPath(s, stem)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(streamPath(s, id), []byte("sealed"), 0o600); err != nil {
		t.Fatal(err)
	}
	write(func(p *pending) { p.ReplyChannel, p.Withdraws = "claude", strings.Repeat("d", 32) })
	if waiting, broken, err := listPending(s); err != nil || len(waiting) != 0 || len(broken) != 1 {
		t.Errorf("a withdrawal note's record with a reply channel: waiting %d, broken %v, %v; want it broken", len(waiting), broken, err)
	}
}
