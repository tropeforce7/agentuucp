//go:build e2e

package e2e

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The previous release, run as itself (D41): its real auu, auu-admin and
// auu-relay, built by run.sh from a clone at its tag and kept in prevBin,
// beside this tree's. Each row asserts the version an old program says
// before it relies on it, olive's auu first of all, since a row that quietly
// ran this tree's auu for the old party would pass and prove nothing. The old party is olive, a fresh person enrolled by
// the old auu in a home of her own on bob's machine: a later build reads an
// earlier build's files and never the reverse, so a home this tree has
// written is not one the old build was promised to read.
var olderRows = []matrixRow{
	{"O01", "old_recipient", "alice writes to bob and to olive, who runs the previous release, olive reads it with everyone it went to and answers them all", o01},
	{"O02", "old_recipient_stream", "the same as a stream, a message too large for an envelope", o02},
	{"O03", "old_relay", "alice writes to several through a relay running the previous release, by bang path and as a stream, which bob's fetch takes by range", o03},
	{"O04", "old_sender_and_tools", "olive writes to alice and to bob on this relay, and the previous release's auu-admin reads its status", o04},
	{"O05", "room_to_old_recipient", "alice saves a room of bob and olive and sends to it, and both read it, olive on the previous release", o05},
	{"O14", "old_answerer_of_a_reply_channel", "alice asks olive, who runs the previous release, to answer on a channel of alice's, olive's release passes over the name and answers on default, and bob on this release, asked the same way, answers on the channel", o14},
	{"O15", "old_handle_host_of_a_status_request", "alice asks olive's handle on the previous release for the state of her jobs, the old handle leaves the note alone though a route of its takes default, and auu jobs ends with nothing in time", o15},
	{"O16", "old_reader_of_this_releases_home", "olive's home is used once by this release, which receives and sends with a reply channel and runs handle with a job and a status request, and the previous release then reads the received and the sent record and the status request, refuses a handle.json that says status by name, and with the key taken out reads the ledger this release wrote", o16},
}

const (
	// prevBin is where the Dockerfile puts the previous release's programs.
	prevBin = "/opt/auu-prev/bin"
	// prevVersion is the release they are, which run.sh's prev names: the
	// two move together, each release.
	prevVersion = "v0.22.0"
	oliveHome   = "/home/bob/.auu-olive"
)

// isPrev fails the row unless the program says it is the previous release.
func isPrev(t *testing.T, r result, program string) {
	t.Helper()
	if r.code != 0 || !strings.HasPrefix(strings.TrimSpace(r.stdout), program+" "+prevVersion) {
		t.Fatalf("%s is not %s: exit %d\n%s%s", program, prevVersion, r.code, r.stdout, r.stderr)
	}
}

// oliveMeets enrols olive with the previous release's auu and makes her a
// peer of alice and of bob, each with an allow list pushed naming the
// other. As carolMeetsAlice does, it raises the relay's registrations an
// hour for the row and puts them back.
func oliveMeets(t *testing.T) *machine {
	t.Helper()
	olive := bob.at(oliveHome)
	olive.bin = prevBin
	isPrev(t, olive.auu("version"), "auu")
	undoThenRestart(t, relay.edit(t, relaySettings, `"access_log": "minimal",`,
		`"access_log": "minimal",`+"\n"+`  "limits": {"registrations_per_hour": 100},`))
	relayRestart(t)
	t.Cleanup(func() { bob.root("rm -rf " + oliveHome) })
	tok := issueToken(t, "--note", "olive")
	if r := olive.auu("enrol", "--name", "olive", "--label", "olive-box", "--yes", tok); r.code != 0 {
		t.Fatalf("olive could not enrol: %s%s", r.stdout, r.stderr)
	}
	line := strings.TrimSpace(olive.auu("id", "export").stdout)
	for _, m := range []*machine{alice, bob} {
		m := m
		expectCode(t, m.auu("peers", "add", line), 0)
		t.Cleanup(func() {
			m.auu("peers", "rm", "olive")
			m.auu("allow", "push")
		})
		expectCode(t, m.auu("allow", "push"), 0)
	}
	expectCode(t, olive.auu("peers", "add", state.aliceLine), 0)
	expectCode(t, olive.auu("peers", "add", state.bobLine), 0)
	expectCode(t, olive.auu("allow", "push"), 0)
	return olive
}

// sentToSeveral is what send --json says of a message to several.
type sentToSeveral struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Recipients []struct {
		Name    string `json:"name"`
		Path    string `json:"path"`
		RelayID int64  `json:"relay_id"`
		Code    string `json:"code"`
		Error   string `json:"error"`
		Waiting bool   `json:"waiting"`
	} `json:"recipients"`
}

// sendSeveral sends from alice to everyone in to and fails the row unless
// every copy was taken by the relay.
func sendSeveral(t *testing.T, to string, args ...string) sentToSeveral {
	t.Helper()
	var s sentToSeveral
	r := alice.auu(append([]string{"send", "--to", to, "--json"}, args...)...)
	if r.code != 0 {
		t.Fatalf("send: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	jsonOf(t, r, &s)
	if want := len(strings.Split(to, ",")); len(s.Recipients) != want {
		t.Fatalf("send: %d recipients, want %d: %+v", len(s.Recipients), want, s)
	}
	for _, c := range s.Recipients {
		if c.RelayID == 0 || c.Code != "" || c.Error != "" || c.Waiting {
			t.Fatalf("a copy was not taken: %+v", s)
		}
	}
	return s
}

// readBySubject is the machine's inbox --json and the one message in it
// with the subject, which must have nothing kept for a newer build and
// nothing unreadable in the fetch.
func readBySubject(t *testing.T, m *machine, subject string) (id string, ignored []string) {
	t.Helper()
	var in newerFetch
	r := m.auu("inbox", "--json")
	if r.code != 0 {
		t.Fatalf("%s inbox --json: exit %d\n%s%s", m, r.code, r.stdout, r.stderr)
	}
	jsonOf(t, r, &in)
	if in.Fetch.Unreadable != 0 || len(in.Fetch.Newer) != 0 {
		t.Fatalf("%s's fetch: %+v, want nothing unreadable and nothing waiting for a newer auu", m, in.Fetch)
	}
	for _, msg := range in.Messages {
		if msg.Subject != subject {
			continue
		}
		if id != "" {
			t.Fatalf("%s holds %q twice", m, subject)
		}
		if msg.Newer != "" || msg.DroppedSections != 0 {
			t.Fatalf("%s: %+v, want it read whole", m, msg)
		}
		id, ignored = msg.ID, msg.IgnoredSections
	}
	if id == "" {
		t.Fatalf("%s does not hold %q:\n%s", m, subject, r.stdout)
	}
	return id, ignored
}

// nothingDamaged fails the row if any of the homes keeps a message under
// damaged/: nothing in this family is malformed or needs a newer build.
func nothingDamaged(t *testing.T, ms ...*machine) {
	t.Helper()
	for _, m := range ms {
		r := m.exec("", "sh", "-c", "ls -A "+shq(m.home+"/damaged")+" 2>/dev/null")
		if strings.TrimSpace(r.stdout) != "" {
			t.Errorf("%s keeps something under %s/damaged:\n%s", m, m.home, r.stdout)
		}
	}
}

func o01(t *testing.T) {
	olive := oliveMeets(t)
	subject := "to bob and olive"
	sendSeveral(t, "bob,olive", "--subject", subject, "one message, two readers")

	id := oldReadsAll(t, olive, subject, "one message, two readers")

	// Her reply --all answers alice and bob, through the relay the message
	// came by.
	replied := "olive's answer to everyone"
	expectCode(t, olive.auu("reply", id, "--all", "--subject", replied, "answered by the previous release"), 0)
	for _, m := range []*machine{alice, bob} {
		rid, _ := readBySubject(t, m, replied)
		expectSays(t, m.auu("read", rid), 0, "answered by the previous release")
	}

	bid, _ := readBySubject(t, bob, subject)
	r := bob.auu("read", bid)
	expectSays(t, r, 0, "one message, two readers")
	if to := lineWith(r.stdout, "to:"); !strings.Contains(to, "you") || !strings.Contains(to, "olive") {
		t.Errorf("bob's to: line is %q, want him and olive", to)
	}
	nothingDamaged(t, alice, bob, olive)
	verdict(t, "ok", "The previous release reads a message to several whole, passing over no section, names everyone "+
		"it went to, and answers them all with reply --all.")
}

// oldReadsAll is the previous release's olive reading a message to her and
// bob: nothing passed over in --json, the text, and a to: line naming bob
// and her. It returns the message's id.
func oldReadsAll(t *testing.T, olive *machine, subject, text string) string {
	t.Helper()
	id, ignored := readBySubject(t, olive, subject)
	if len(ignored) != 0 {
		t.Errorf("olive's --json names %q in ignored_sections, want none", ignored)
	}
	r := olive.auu("read", id)
	expectSays(t, r, 0, text)
	expectNot(t, r, "newer", "malformed")
	if to := lineWith(r.stdout, "to:"); strings.TrimSpace(to) != "to:      bob, you" {
		t.Errorf("olive's to: line is %q, want bob and her", to)
	}
	return id
}

func o02(t *testing.T) {
	olive := oliveMeets(t)
	subject := "a large one to bob and olive"
	expectCode(t, alice.exec("", "sh", "-c", "head -c 102400 /dev/urandom > /home/alice/o02.bin"), 0)
	t.Cleanup(func() { alice.exec("", "rm", "-f", "/home/alice/o02.bin") })
	s := sendSeveral(t, "bob,olive", "--subject", subject, "--attach", "/home/alice/o02.bin", "large")
	if s.Kind != "stream" {
		t.Fatalf("sent as %q, want a stream", s.Kind)
	}

	id, ignored := readBySubject(t, olive, subject)
	if len(ignored) != 0 {
		t.Errorf("olive's --json names %q in ignored_sections, want none", ignored)
	}
	out := "/home/bob/o02-olive"
	t.Cleanup(func() { bob.root("rm -rf " + out) })
	expectSays(t, olive.auu("extract", id, "--out", out), 0, "wrote "+out+"/o02.bin")
	sum := func(m *machine, path string) string {
		if f := strings.Fields(m.exec("", "sha256sum", path).stdout); len(f) > 0 {
			return f[0]
		}
		return ""
	}
	if a, o := sum(alice, "/home/alice/o02.bin"), sum(bob, out+"/o02.bin"); a == "" || a != o {
		t.Errorf("olive's copy hashes %s, alice's file %s", o, a)
	}
	readBySubject(t, bob, subject)
	nothingDamaged(t, alice, bob, olive)
	verdict(t, "ok", "The previous release reads a stream to several whole, passing over no section of its manifest, "+
		"and the payload is the sender's to the byte.")
}

func o03(t *testing.T) {
	olive := oliveMeets(t)
	m := previousRelay(t)

	// An envelope to bob and, by bang path through relay-b and relay-c, to
	// dave: the copy for dave is a user's forward carrying the count, which
	// the old relay holds to its own max_recipients.
	subject := "through the previous relay"
	s := sendSeveral(t, "bob,bee!see!dave", "--subject", subject, "two copies, one forwarded")
	if s.Recipients[1].Path == "" {
		t.Errorf("dave's copy went with no path: %+v", s)
	}
	bid, _ := readBySubject(t, bob, subject)
	r := bob.auu("read", bid)
	expectSays(t, r, 0, "two copies, one forwarded")
	// dave is not on bob's list, so bob's to: line names him by his short
	// fingerprint.
	if to := lineWith(r.stdout, "to:"); !strings.Contains(to, "you") || !strings.Contains(to, "<"+state.daveFP[:16]+">") {
		t.Errorf("bob's to: line is %q, want him and dave's short fingerprint", to)
	}
	var did string
	for i := 0; i < 30 && did == ""; i++ {
		var in newerFetch
		jsonOf(t, dave.auu("inbox", "--json"), &in)
		for _, msg := range in.Messages {
			if msg.Subject == subject {
				did = msg.ID
			}
		}
		if did == "" {
			time.Sleep(time.Second)
		}
	}
	if did == "" {
		t.Fatal("dave's forwarded copy never arrived")
	}

	// A stream to bob and olive: each open carries the count, which the
	// old relay holds to its max_recipients as well.
	streamSubject := "a large one through the previous relay"
	expectCode(t, alice.exec("", "sh", "-c", "head -c 102400 /dev/urandom > /home/alice/o03.bin"), 0)
	t.Cleanup(func() { alice.exec("", "rm", "-f", "/home/alice/o03.bin") })
	if k := sendSeveral(t, "bob,olive", "--subject", streamSubject, "--attach", "/home/alice/o03.bin", "large").Kind; k != "stream" {
		t.Fatalf("sent as %q, want a stream", k)
	}
	// Bob's fetch is this release's client alone in the old relay's log:
	// every request it makes for the stream's bytes carries a Range, the
	// header, the manifest and then the payload from past them, and this
	// release takes nothing but a 206 for exactly the span it asked for, so
	// a relay that answered otherwise would leave the stream waiting and
	// readBySubject would not find it. The minimal access log names the
	// route and the status and not the header, so the 206s are the Range
	// seen from the relay's side.
	bm := logMark()
	readBySubject(t, bob, streamSubject)
	for _, line := range blobLinesSince(t, bm, 3) {
		if !strings.Contains(line, "status=206") {
			t.Errorf("the previous relay answered bob's range with %q, want 206", line)
		}
	}
	readBySubject(t, olive, streamSubject)

	expectNot(t, result{stdout: relayLogSince(m)}, "needs-newer", "too-many-recipients", "malformed")
	nothingDamaged(t, alice, bob, olive, dave)
	verdict(t, "ok", "A relay on the previous release takes every copy of a message to several, by bang path and as "+
		"a stream: the count on a stream's open and on a user's forward is one it knows and holds within its own limit, "+
		"and it answers each range this release's fetch asks of the stream 206 with the span this release holds it to.")
}

// previousRelay swaps the relay's own program for the previous release's
// for the row, and puts it back after, checked as this tree's again before
// the next row. The old one is copied beside it and renamed over it, since
// a running program cannot be written to.
//
// The previous release and this tree write the same schema, 14, so the
// database is the one both read and nothing is stepped down or carried
// back. When a release next raises the schema, the row that swaps the
// relay takes the database down by hand first, as this function did for
// v0.21.1 and schema 13 (git show v0.22.0:docker/testing/matrix_o_test.go
// has stepDownTo13). The program is put back in the relay's own container
// whether it is running or not: a stopped container is reached by a fresh
// one from the image, which holds this tree's program and none of the
// row's, so a stopped relay's program is put back by docker cp. It
// returns the mark of the old relay's start.
func previousRelay(t *testing.T) mark {
	t.Helper()
	relay.mustRoot(t, "cp -p /usr/local/bin/auu-relay /usr/local/bin/auu-relay.this && "+
		"cp -p "+prevBin+"/auu-relay /usr/local/bin/auu-relay.prev && "+
		"mv /usr/local/bin/auu-relay.prev /usr/local/bin/auu-relay")
	t.Cleanup(func() {
		if relayRunning() {
			if r := relay.root("mv /usr/local/bin/auu-relay.this /usr/local/bin/auu-relay"); r.code != 0 {
				t.Errorf("putting this tree's relay back: exit %d\n%s%s", r.code, r.stdout, r.stderr)
			}
		} else {
			local := filepath.Join(t.TempDir(), "auu-relay")
			for _, args := range [][]string{
				{"cp", relay.id + ":/usr/local/bin/auu-relay.this", local},
				{"cp", local, relay.id + ":/usr/local/bin/auu-relay"},
			} {
				if r := runHost(nil, "docker", args...); r.code != 0 {
					t.Errorf("putting this tree's relay back into the stopped container: docker %s: %s", strings.Join(args, " "), r.stderr)
				}
			}
		}
		m := relayRestart(t)
		log := relayLogSince(m)
		if strings.Contains(log, "version="+prevVersion) {
			t.Errorf("the relay is still %s after it was put back", prevVersion)
		}
		// The same schema on both sides: started at 14 with nothing carried.
		if !strings.Contains(log, "schema=14") || strings.Contains(log, " from=") {
			t.Errorf("this tree's relay did not start at schema 14 with nothing carried:\n%s", log)
		}
	})
	relayStop(t)
	m := relayStart(t)
	isPrev(t, relayAuu.exec("", "/usr/local/bin/auu-relay", "--version"), "auu-relay")
	if !strings.Contains(relayLogSince(m), "version="+prevVersion+" schema=14") {
		t.Fatalf("the relay did not start as %s at schema 14:\n%s", prevVersion, relayLogSince(m))
	}
	return m
}

// blobLinesSince waits for at least n of the relay's access lines for a
// stream's bytes after the mark and returns every one there is. A line is
// written as its request ends, which can be a moment after the client has
// read the last byte, so the lines are waited for rather than read once.
func blobLinesSince(t *testing.T, m mark, n int) []string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var lines []string
		log := relayLogSince(m)
		for _, line := range strings.Split(log, "\n") {
			if strings.Contains(line, "path=/v1/mailbox/{fp}/{id}/blob ") {
				lines = append(lines, line)
			}
		}
		if len(lines) >= n {
			return lines
		}
		if time.Now().After(deadline) {
			t.Fatalf("the relay logged %d fetches of a stream's bytes, want at least %d; it says:\n%s", len(lines), n, log)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func o04(t *testing.T) {
	olive := oliveMeets(t)
	for _, to := range []*machine{alice, bob} {
		subject := fmt.Sprintf("from the previous release to %s", to.user)
		expectCode(t, olive.auu("send", "--to", to.user, "--subject", subject, "sent by "+prevVersion), 0)
		id, ignored := readBySubject(t, to, subject)
		if len(ignored) != 0 {
			t.Errorf("%s ignored %q of a message that carries no section", to, ignored)
		}
		expectSays(t, to.auu("read", id), 0, "sent by "+prevVersion)
	}

	oldOperator := *operator
	oldOperator.bin = prevBin
	isPrev(t, oldOperator.admin("version"), "auu-admin")
	r := oldOperator.admin("status")
	expectCode(t, r, 0)
	stderrIs(t, r, "")
	nothingDamaged(t, alice, bob, olive)
	verdict(t, "ok", "The previous release sends to this one as it always did, and its auu-admin reads this relay's "+
		"status.")
}

func o05(t *testing.T) {
	olive := oliveMeets(t)
	// The room is alice's alone: nothing of it is posted, so olive's
	// release has nothing to know. It has rooms of its own and names one on
	// a read where a room saved on her machine holds exactly those people,
	// and she saves none, so her read names none, as bob's does not.
	expectCode(t, alice.auu("room", "create", "pair", "bob", "olive"), 0)
	t.Cleanup(func() { expectCode(t, alice.auu("room", "delete", "pair", "--yes"), 0) })

	subject := "to the room pair"
	var s sentToSeveral
	r := alice.auu("send", "--to", "pair", "--json", "--subject", subject, "one message, a room of two")
	if r.code != 0 {
		t.Fatalf("send to the room: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	jsonOf(t, r, &s)
	if len(s.Recipients) != 2 || s.Recipients[0].Name != "bob" || s.Recipients[1].Name != "olive" {
		t.Fatalf("the room went to %+v, want bob then olive", s.Recipients)
	}
	for _, c := range s.Recipients {
		if c.RelayID == 0 || c.Code != "" || c.Error != "" || c.Waiting {
			t.Fatalf("a copy was not taken: %+v", s)
		}
	}

	oid := oldReadsAll(t, olive, subject, "one message, a room of two")
	expectNot(t, olive.auu("read", oid), "room:")
	bid, _ := readBySubject(t, bob, subject)
	r = bob.auu("read", bid)
	expectSays(t, r, 0, "one message, a room of two")
	expectNot(t, r, "room:")
	expectSays(t, alice.auu("read", s.ID), 0, "room:    pair")
	nothingDamaged(t, alice, bob, olive)
	verdict(t, "ok", "A room is a message to several on the wire: the previous release reads it whole with everyone it "+
		"went to, the room's name travels nowhere, so neither olive's read nor bob's names one, and alice's own read names it.")
}

// O14: a sender on this release names the channel of her own mailbox an
// answer should go to. The previous release keeps the reply-channel
// section as one it does not know, names it in ignored_sections, and its
// reply goes to her default, where every reply went before; this
// release's bob, asked the same way, answers on the channel without being
// told. Nothing is damaged and nothing waits for a newer build: the
// section is not critical.
func o14(t *testing.T) {
	olive := oliveMeets(t)
	const back = "o14 answers"
	if r := alice.auu("channel", "create", back); r.code != 0 {
		t.Fatalf("alice's channel: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	t.Cleanup(func() {
		if r := alice.auu("channel", "delete", back); r.code != 0 {
			t.Errorf("deleting alice's channel: exit %d\n%s%s", r.code, r.stdout, r.stderr)
		}
	})

	sendJSON(t, alice, "olive", "--subject", "o14 to the previous release", "--reply-channel", back, "answer me where I read")
	oid, ignored := readBySubject(t, olive, "o14 to the previous release")
	if len(ignored) != 1 || ignored[0] != "reply-channel" {
		t.Errorf("the previous release lists ignored sections %v, want reply-channel alone", ignored)
	}
	expectCode(t, olive.auu("reply", oid, "--subject", "o14 from the previous release", "answered by the previous release"), 0)
	// The same as a stream, whose manifest carries the section.
	streamed := sendJSON(t, alice, "olive", "--subject", "o14 as a stream", "--reply-channel", back, "--stream", "--attach", "/etc/hostname", "a stream that names the channel")
	if streamed.Kind != "stream" {
		t.Fatalf("the stream went as %q", streamed.Kind)
	}
	if _, ignored := readBySubject(t, olive, "o14 as a stream"); len(ignored) != 1 || ignored[0] != "reply-channel" {
		t.Errorf("the previous release lists a stream's ignored sections as %v, want reply-channel alone", ignored)
	}

	sendJSON(t, alice, "bob", "--subject", "o14 to this release", "--reply-channel", back, "answer me where I read")
	bid, ignored := readBySubject(t, bob, "o14 to this release")
	if len(ignored) != 0 {
		t.Errorf("this release lists ignored sections %v, want none: it reads the section", ignored)
	}
	expectSays(t, bob.auu("read", bid), 0, "reply to channel: "+back)
	expectSays(t, bob.auu("reply", bid, "--subject", "o14 from this release", "answered by this release"), 0, `to channel "`+back+`"`)

	var in struct {
		Messages []struct {
			Subject string `json:"subject"`
			Channel string `json:"channel"`
		} `json:"messages"`
	}
	r := alice.auu("inbox", "--json")
	if r.code != 0 {
		t.Fatalf("alice's inbox --json: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	jsonOf(t, r, &in)
	got := map[string]string{}
	for _, m := range in.Messages {
		got[m.Subject] = m.Channel
	}
	if got["o14 from the previous release"] != "default" || got["o14 from this release"] != back {
		t.Errorf("alice's answers are filed under %v, want the previous release's under default and this release's under %q", got, back)
	}
	nothingDamaged(t, alice, bob, olive)
	verdict(t, "ok", "The previous release keeps the reply-channel section unread and names it in ignored_sections, on "+
		"an envelope and on a stream's manifest alike, and answers the envelope on the asker's default, as it always "+
		"did; this release, asked the same way, answers on the channel named.")
}

// O15: a caller on this release asks a handle host on the previous release
// for the state of her jobs. The request is a note, and the old handle
// takes asks alone, so it leaves the note where it is, unanswered and no
// job, even with a route on default, the channel the note arrives on,
// while an ask sent the same way is run by the same round. auu jobs ends
// at exit 3, saying the host may not answer.
func o15(t *testing.T) {
	olive := oliveMeets(t)
	handleJSON := oliveHome + "/handle.json"
	if r := bob.exec(`{"v":1,"routes":{"everything":{"channel":"default","command":["/bin/true"]}}}`+"\n",
		"sh", "-c", "cat > "+shq(handleJSON)); r.code != 0 {
		t.Fatalf("writing olive's handle.json: %s%s", r.stdout, r.stderr)
	}
	// The first round is the route's baseline, which leaves what is there.
	expectCode(t, olive.auu("handle", "run", "--once"), 0)

	// auu jobs first, to its end: nothing answers, and it says so at 3.
	asked := alice.auu("jobs", "--to", "olive", "--timeout", "8s", "--interval", "5s", "--json")
	if asked.code != 3 {
		t.Fatalf("auu jobs to a host on the previous release: exit %d, want 3\n%s%s", asked.code, asked.stdout, asked.stderr)
	}
	var out struct {
		Request  string `json:"request"`
		Answered bool   `json:"answered"`
	}
	jsonOf(t, asked, &out)
	if out.Answered || out.Request == "" {
		t.Fatalf("auu jobs says %+v, want a request sent and no answer", out)
	}
	// An ask sent the same way, so that the round below has something the
	// route does take: the note's absence from its jobs then means the
	// old handle met it and left it, and not that the route took nothing.
	control := sendJSON(t, alice, "olive", "--subject", "o15 an ask on default", "run this")
	// Both are on the relay now, and this round is the one that fetches
	// them.
	round := olive.auu("handle", "run", "--once", "--json")
	expectCode(t, round, 0)
	var ran struct {
		Jobs []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"jobs"`
	}
	jsonOf(t, round, &ran)
	if len(ran.Jobs) != 1 || ran.Jobs[0].ID != control.ID || ran.Jobs[0].State != "succeeded" {
		t.Fatalf("the previous release's round ran %+v, want the one ask and never the status request", ran.Jobs)
	}
	led := olive.exec("", "sh", "-c", "cat "+shq(oliveHome+"/handle/ledger.json"))
	if led.code != 0 || !strings.Contains(led.stdout, control.ID) || strings.Contains(led.stdout, out.Request) {
		t.Errorf("the previous release's ledger: exit %d, want the ask as a job and the status request as none:\n%s", led.code, led.stdout)
	}
	// The round fetched the note: it is in olive's inbox with nothing more
	// to deliver, read whole, its section passed over by name.
	var held newerFetch
	r := olive.auu("inbox", "--json")
	jsonOf(t, r, &held)
	if r.code != 0 || held.Fetch.Delivered != 0 {
		t.Errorf("olive's fetch after the round delivered %d; the round should have fetched the request already", held.Fetch.Delivered)
	}
	nid, ignored := readBySubject(t, olive, "job status")
	if nid != out.Request || len(ignored) != 1 || ignored[0] != "status-request" {
		t.Errorf("olive holds the request as %s with ignored sections %v, want %s and status-request", nid, ignored, out.Request)
	}
	expectSays(t, olive.auu("read", nid), 0, "type:    note", "A request for the status of the sender's jobs on this host.")
	if replies := fetchJSON(t, alice); true {
		for _, m := range replies.Messages {
			if m.InReplyTo == out.Request {
				t.Errorf("alice holds a reply to her status request from a host on the previous release: %+v", m)
			}
		}
	}
	nothingDamaged(t, alice, olive)
	verdict(t, "ok", "A status request is a note, which the previous release's handle leaves alone in a round that "+
		"runs an ask on the same channel: it is no job, nothing answers it, the old release names its section in "+
		"ignored_sections, and auu jobs ends at exit 3 with nothing in time.")
}

// O16: going back. Olive's home is the previous release's, used once by
// this release and then by the previous release again, which is what a
// person who upgrades and goes back has. This release receives an ask
// that names a reply channel, sends one that names one, and runs handle
// with a job and a status request, so the home holds a received and a
// sent record with the reply-channel section, a status request, its
// answer's sent record, a handle ledger and handle/status.json. The
// previous release then reads the received and the sent record and the
// status request, refuses by name a handle.json
// that says status, and with the key taken out runs a round on the ledger
// this release wrote and lists its job.
func o16(t *testing.T) {
	olive := oliveMeets(t)
	upgraded := *olive
	upgraded.bin = ""
	if r := upgraded.auu("version"); r.code != 0 || strings.Contains(r.stdout, prevVersion) {
		t.Fatalf("the upgraded olive is not this tree's auu: exit %d\n%s", r.code, r.stdout)
	}
	handleJSON := oliveHome + "/handle.json"
	writeHandle := func(top string) {
		t.Helper()
		if r := bob.exec(`{"v":1,`+top+`"routes":{"work":{"channel":"o16 work","command":["/bin/true"]}}}`+"\n",
			"sh", "-c", "cat > "+shq(handleJSON)); r.code != 0 {
			t.Fatalf("writing olive's handle.json: %s%s", r.stdout, r.stderr)
		}
	}

	// This release's turn in the home.
	sendJSON(t, alice, "olive", "--subject", "o16 received by this release", "--reply-channel", "o16 back", "an ask that names a channel")
	received, _ := readBySubject(t, &upgraded, "o16 received by this release")
	sentByNew := struct {
		ID string `json:"id"`
	}{}
	r := upgraded.auu("send", "--to", "alice", "--json", "--subject", "o16 sent by this release", "--reply-channel", "o16 mine", "a message that names a channel")
	if r.code != 0 {
		t.Fatalf("this release sending from olive's home: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	jsonOf(t, r, &sentByNew)
	expectCode(t, upgraded.auu("channel", "create", "o16 work"), 0)
	writeHandle(`"status":"on",`)
	expectSays(t, upgraded.auu("handle", "check"), 0, "status on:")
	expectCode(t, upgraded.auu("handle", "run", "--once"), 0)
	job := sendJSON(t, alice, "olive", "--channel", "o16 work", "--subject", "o16 a job", "run this")
	// The job is run by one round and asked about in the next: a request
	// that arrives with its ask is answered before that round's jobs run.
	expectCode(t, upgraded.auu("handle", "run", "--once"), 0)
	var asked struct {
		Request string `json:"request"`
		Thread  string `json:"thread"`
	}
	r = alice.auu("jobs", "--to", "olive", "--no-wait", "--json")
	if r.code != 0 {
		t.Fatalf("auu jobs --no-wait: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	jsonOf(t, r, &asked)
	expectCode(t, upgraded.auu("handle", "run", "--once"), 0)
	expectSays(t, alice.auu("wait", "--thread", asked.Thread, "--timeout", "30s", "--interval", "5s"), 0, job.ID+" succeeded")
	for _, f := range []string{"/handle/ledger.json", "/handle/status.json"} {
		if !olive.exists(oliveHome + f) {
			t.Fatalf("this release left no %s in olive's home", f)
		}
	}

	// The previous release's turn.
	isPrev(t, olive.auu("version"), "auu")
	var in newerFetch
	r = olive.auu("inbox", "--json")
	if r.code != 0 {
		t.Fatalf("the previous release's inbox on the home this release used: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	jsonOf(t, r, &in)
	if in.Fetch.Unreadable != 0 || len(in.Fetch.Newer) != 0 {
		t.Errorf("the previous release's fetch: %+v, want nothing unreadable and nothing waiting", in.Fetch)
	}
	saw := map[string][]string{}
	for _, m := range in.Messages {
		saw[m.ID] = append([]string{"listed"}, m.IgnoredSections...)
	}
	if got := saw[received]; len(got) != 2 || got[1] != "reply-channel" {
		t.Errorf("the record this release received, as the previous release lists it: %v, want reply-channel passed over", got)
	}
	if got := saw[asked.Request]; len(got) != 2 || got[1] != "status-request" {
		t.Errorf("the status request, as the previous release lists it: %v, want status-request passed over", got)
	}
	expectSays(t, olive.auu("read", received), 0, "an ask that names a channel")
	expectSays(t, olive.auu("read", sentByNew.ID), 0, "a message that names a channel")
	expectSays(t, olive.auu("read", asked.Request), 0, "type:    note")
	// The handle.json this release took is refused by name, and nothing
	// runs; with the key taken out, the ledger this release wrote is read.
	check := olive.auu("handle", "check")
	if check.code == 0 || !strings.Contains(check.out(), `unknown field "status"`) {
		t.Errorf("the previous release's check of a handle.json that says status: exit %d, want it refused by name\n%s", check.code, check.out())
	}
	if run := olive.auu("handle", "run", "--once"); run.code == 0 || !strings.Contains(run.out(), `unknown field "status"`) {
		t.Errorf("the previous release's run on a handle.json that says status: exit %d, want it refused by name\n%s", run.code, run.out())
	}
	writeHandle("")
	expectCode(t, olive.auu("handle", "check"), 0)
	expectCode(t, olive.auu("handle", "run", "--once"), 0)
	expectSays(t, olive.auu("handle", "jobs"), 0, job.ID[:12], "succeeded")
	nothingDamaged(t, alice, olive)
	verdict(t, "ok", "A home this release has used goes back to the previous release: it reads the received and the sent "+
		"record that carry a reply channel and the status request, passing over each section by name, refuses a "+
		"handle.json that says status by that key's name until it is taken out, and then runs on the ledger this "+
		"release wrote and lists its job. Not in the row, of what the release note says of going back: a stream sent "+
		"with a reply channel and left in the outbox, and an answer kept unsettled with its mark that it went to default.")
}
