package envelope

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/tropeforce7/agentuucp/internal/jobstatus"
	"github.com/tropeforce7/agentuucp/internal/message"
	"github.com/tropeforce7/agentuucp/internal/wire"
)

const statusThread = "0123456789abcdef0123456789abcdef"

func rawStatus(name, data string) wire.Section {
	return wire.Section{Name: name, Data: json.RawMessage(data)}
}

// A status request and its answer each seal and open to the same message
// with its section read and held; not critical, so version 1.
func TestAStatusRequestAndItsAnswerRoundTrip(t *testing.T) {
	alice, bob := pair(t)
	req, err := jobstatus.RequestSection([]string{withdrawnID})
	if err != nil {
		t.Fatal(err)
	}
	env, _, err := SealSections(alice, bob.Public(), "", jobstatus.RequestBody(statusThread), []wire.Section{req})
	if err != nil {
		t.Fatal(err)
	}
	inner, _, err := Open(bob, env)
	if err != nil || env.V != Version {
		t.Fatalf("the request: version %d, %v", env.V, err)
	}
	got, err := jobstatus.CheckRequestSections(inner.Sections, inner.Body)
	if err != nil || got == nil || len(got.IDs) != 1 || got.IDs[0] != withdrawnID {
		t.Fatalf("the opened request: %+v, %v", got, err)
	}

	ans, err := jobstatus.AnswerSection(jobstatus.Answer{Jobs: []jobstatus.Job{{ID: withdrawnID, State: jobstatus.StateUnknown}}})
	if err != nil {
		t.Fatal(err)
	}
	reply := message.Body{Type: message.TypeReply, Thread: statusThread, InReplyTo: inner.ID, Text: "handle: 1 job"}
	env, _, err = SealSections(bob, alice.Public(), "", reply, []wire.Section{ans})
	if err != nil {
		t.Fatal(err)
	}
	back, _, err := Open(alice, env)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := jobstatus.CheckAnswerSections(back.Sections, back.Body); err != nil || a == nil || len(a.Jobs) != 1 {
		t.Fatalf("the opened answer: %+v, %v", a, err)
	}
}

// The sealer holds both sections to their rules before anything is
// signed: a request on an ask, one that names a path, an answer on a
// note, one whose job breaks the rule, and either marked critical.
func TestTheSealerHoldsTheStatusSectionsBeforeItSigns(t *testing.T) {
	alice, bob := pair(t)
	note := jobstatus.RequestBody(statusThread)
	reply := message.Body{Type: message.TypeReply, Thread: statusThread, InReplyTo: withdrawnID, Text: "x"}
	goodReq := rawStatus(jobstatus.RequestName, `{"ids":[]}`)
	goodAns := rawStatus(jobstatus.AnswerName, `{"jobs":[],"more":0}`)
	critical := goodReq
	critical.Critical = true
	for _, row := range []struct {
		name string
		b    message.Body
		sec  wire.Section
		want string
	}{
		{"a request on an ask", body(t), goodReq, "only a note carries one"},
		{"a request naming a path", note, rawStatus(jobstatus.RequestName, `{"ids":["../../etc/passwd"]}`), "not a message id"},
		{"a request with fifty-one ids", note, rawStatus(jobstatus.RequestName, `{"ids":[`+strings.Repeat(`"`+withdrawnID+`",`, 50)+`"`+statusThread+`"]}`), "51 ids"},
		{"a request over its cap", note, rawStatus(jobstatus.RequestName, `"`+strings.Repeat("a", jobstatus.MaxRequestBytes)+`"`), "over the 4096"},
		{"a critical request", note, critical, "marked critical"},
		{"an answer on a note", note, goodAns, "not on a reply to a message"},
		{"an answer whose job names a path", reply, rawStatus(jobstatus.AnswerName, `{"jobs":[{"id":"../x","state":"unknown"}],"more":0}`), "not a message id"},
		{"an answer with a negative count", reply, rawStatus(jobstatus.AnswerName, `{"jobs":[],"more":-1}`), "outside 0 to"},
		{"an answer with a field it does not have", reply, rawStatus(jobstatus.AnswerName, `{"jobs":[],"more":0,"route":"import"}`), `unknown field "route"`},
	} {
		env, inner, err := SealSections(alice, bob.Public(), "", row.b, []wire.Section{row.sec})
		if env != nil || inner != nil || err == nil || !strings.Contains(err.Error(), row.want) {
			t.Errorf("%s: sealed %v, %v; want nothing sealed and a refusal saying %q", row.name, env != nil, err, row.want)
		}
	}
}

// Open holds both sections to their rules once the signature has
// verified: a signed record whose section breaks its rule is malformed,
// and the same record with a good section opens.
func TestAStatusSectionThatBreaksItsRuleIsMalformedAtOpen(t *testing.T) {
	alice, bob := pair(t)
	note := jobstatus.RequestBody(statusThread)
	reply := message.Body{Type: message.TypeReply, Thread: statusThread, InReplyTo: withdrawnID, Text: "x"}
	for _, row := range []struct {
		name string
		b    message.Body
		sec  wire.Section
		want string
	}{
		{"a request on an ask", body(t), rawStatus(jobstatus.RequestName, `{"ids":[]}`), "only a note carries one"},
		{"a request naming a path", note, rawStatus(jobstatus.RequestName, `{"ids":["../../etc/passwd"]}`), "not a message id"},
		{"a request over its cap", note, rawStatus(jobstatus.RequestName, `"`+strings.Repeat("a", jobstatus.MaxRequestBytes)+`"`), "over the 4096"},
		{"an answer on a note", note, rawStatus(jobstatus.AnswerName, `{"jobs":[],"more":0}`), "not on a reply to a message"},
		{"an answer whose job names a path", reply, rawStatus(jobstatus.AnswerName, `{"jobs":[{"id":"../x","state":"unknown"}],"more":0}`), "not a message id"},
		{"an answer whose channel has an ESC", reply, rawStatus(jobstatus.AnswerName, `{"jobs":[{"id":"`+withdrawnID+`","thread":"`+statusThread+`","channel":"a\u001bb","state":"queued"}],"more":0}`), "channel is not a channel's name"},
		{"an answer in a state nobody is in", reply, rawStatus(jobstatus.AnswerName, `{"jobs":[{"id":"`+withdrawnID+`","state":"exploded"}],"more":0}`), "a state that is not a job's"},
		{"an answer over its cap", reply, rawStatus(jobstatus.AnswerName, `"`+strings.Repeat("a", jobstatus.MaxAnswerBytes)+`"`), "over the 98304"},
	} {
		t.Run(row.name, func(t *testing.T) {
			env := sealRecord(t, alice, bob.Public(), Version, noteRecord(t, alice, bob, Version, row.b, []wire.Section{row.sec}))
			_, _, err := Open(bob, env)
			if !errors.Is(err, ErrMalformed) || !strings.Contains(causeOf(err), row.want) {
				t.Fatalf("got %v (%s); want malformed, saying %q", err, causeOf(err), row.want)
			}
		})
	}
	for _, good := range []struct {
		b   message.Body
		sec wire.Section
	}{
		{note, rawStatus(jobstatus.RequestName, `{"ids":[]}`)},
		{reply, rawStatus(jobstatus.AnswerName, `{"jobs":[],"more":0}`)},
	} {
		env := sealRecord(t, alice, bob.Public(), Version, noteRecord(t, alice, bob, Version, good.b, []wire.Section{good.sec}))
		if _, _, err := Open(bob, env); err != nil {
			t.Fatalf("a good %s: %v", good.sec.Name, err)
		}
	}
}

// The rules are read only under the signature, and before the sort: a
// status section that breaks its rule in a record whose signature does
// not verify is refused for the signature, and beside a critical section
// this build does not know it is malformed, never one that needs a newer
// auu.
func TestAStatusSectionIsReadUnderTheSignatureAndBeforeTheSort(t *testing.T) {
	alice, bob := pair(t)
	mallory := readers(t, 1)[0]
	note := jobstatus.RequestBody(statusThread)
	reply := message.Body{Type: message.TypeReply, Thread: statusThread, InReplyTo: withdrawnID, Text: "x"}
	for _, c := range []struct {
		b      message.Body
		broken wire.Section
	}{
		{note, rawStatus(jobstatus.RequestName, `{"ids":["../x"]}`)},
		{reply, rawStatus(jobstatus.AnswerName, `{"jobs":[{"id":"../x","state":"unknown"}],"more":0}`)},
	} {
		env := sealRecord(t, mallory, bob.Public(), Version, noteRecord(t, alice, bob, Version, c.b, []wire.Section{c.broken}))
		if _, _, err := Open(bob, env); !errors.Is(err, ErrBadSender) {
			t.Errorf("an unsigned %s: %v; want the signature's refusal", c.broken.Name, err)
		}
		env = sealRecord(t, alice, bob.Public(), VersionCritical,
			noteRecord(t, alice, bob, VersionCritical, c.b, []wire.Section{later(true), c.broken}))
		inner, _, err := Open(bob, env)
		if inner != nil || !errors.Is(err, ErrMalformed) || errors.Is(err, wire.ErrNeedsNewer) {
			t.Errorf("a %s beside a critical section: %v, %v; want malformed, never needs-newer", c.broken.Name, inner, err)
		}
	}
}
