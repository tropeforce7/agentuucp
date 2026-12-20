package envelope

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/tropeforce7/agentuucp/internal/message"
	"github.com/tropeforce7/agentuucp/internal/replychannel"
	"github.com/tropeforce7/agentuucp/internal/wire"
)

// rawReplyChannel is a reply-channel section with the data given,
// unchecked.
func rawReplyChannel(data string) wire.Section {
	return wire.Section{Name: replychannel.SectionName, Data: json.RawMessage(data)}
}

// An ask sealed with a reply channel opens to the same ask with the name
// under its signature; not critical, so it is version 1 outside and in,
// which is the version every build since the floor reads.
func TestAReplyChannelRoundTripsUnderTheSignature(t *testing.T) {
	alice, bob := pair(t)
	sec, err := replychannel.Section("claude")
	if err != nil {
		t.Fatal(err)
	}
	env, sealed, err := SealSections(alice, bob.Public(), "codex", body(t), []wire.Section{sec})
	if err != nil {
		t.Fatal(err)
	}
	if env.V != Version || sealed.V != Version {
		t.Fatalf("sealed as version %d outside and %d in; want %d, the section not being critical", env.V, sealed.V, Version)
	}
	inner, _, err := Open(bob, env)
	if err != nil {
		t.Fatal(err)
	}
	if name, err := replychannel.CheckSections(inner.Sections, inner.Body.Type); err != nil || name != "claude" {
		t.Fatalf("the opened record's reply channel: %q, %v", name, err)
	}
	if inner.Channel != "codex" {
		t.Errorf("the channel it was sealed for reads %q; the reply channel is another thing", inner.Channel)
	}
}

// The sealer holds the section to its rule before anything is signed: one
// that breaks it, one marked critical, and one on a message that carries
// none are each refused and nothing is sealed.
func TestTheSealerHoldsAReplyChannelBeforeItSigns(t *testing.T) {
	alice, bob := pair(t)
	good := rawReplyChannel(`{"channel":"claude"}`)
	critical := good
	critical.Critical = true
	knock := message.Body{Type: message.TypeKnock, Thread: "0123456789abcdef0123456789abcdef", Name: "alice", Text: "hello"}
	for _, row := range []struct {
		name string
		b    message.Body
		sec  wire.Section
		want string
	}{
		{"default written out", body(t), rawReplyChannel(`{"channel":"default"}`), "naming no reply channel"},
		{"a name with a slash", body(t), rawReplyChannel(`{"channel":"a/b"}`), `name contains "/"`},
		{"a name one byte over", body(t), rawReplyChannel(`{"channel":"` + strings.Repeat("a", 65) + `"}`), "at most 64"},
		{"over its cap", body(t), rawReplyChannel(`"` + strings.Repeat("a", replychannel.MaxSectionBytes) + `"`), "over the 512"},
		{"a field it does not have", body(t), rawReplyChannel(`{"channel":"claude","colour":"blue"}`), `unknown field "colour"`},
		{"critical", body(t), critical, "marked critical"},
		{"on a knock", knock, good, "only an ask, a reply or a note carries one"},
	} {
		env, inner, err := SealSections(alice, bob.Public(), "", row.b, []wire.Section{row.sec})
		if env != nil || inner != nil || err == nil || !strings.Contains(err.Error(), row.want) {
			t.Errorf("%s: sealed %v, %v; want nothing sealed and a refusal saying %q", row.name, env != nil, err, row.want)
		}
	}
}

// Open holds the section to the rule once the signature has verified: a
// signed ask whose section breaks it is malformed, saying why, and the
// same ask with a good section opens.
func TestAReplyChannelThatBreaksTheRuleIsMalformedAtOpen(t *testing.T) {
	alice, bob := pair(t)
	for _, row := range []struct {
		name string
		sec  wire.Section
		want string
	}{
		{"default written out", rawReplyChannel(`{"channel":"default"}`), "naming no reply channel"},
		{"a name that is a path", rawReplyChannel(`{"channel":"../../etc"}`), `name contains "/"`},
		{"a name with ESC", rawReplyChannel(`{"channel":"a\u001bb"}`), "name contains"},
		{"a name one byte over", rawReplyChannel(`{"channel":"` + strings.Repeat("a", 65) + `"}`), "at most 64"},
		{"over its cap", rawReplyChannel(`"` + strings.Repeat("a", replychannel.MaxSectionBytes) + `"`), "over the 512"},
		{"a field it does not have", rawReplyChannel(`{"channel":"claude","colour":"blue"}`), `unknown field "colour"`},
	} {
		t.Run(row.name, func(t *testing.T) {
			env := sealRecord(t, alice, bob.Public(), Version, noteRecord(t, alice, bob, Version, body(t), []wire.Section{row.sec}))
			_, _, err := Open(bob, env)
			if !errors.Is(err, ErrMalformed) || !strings.Contains(causeOf(err), row.want) {
				t.Fatalf("got %v (%s); want malformed, saying %q", err, causeOf(err), row.want)
			}
		})
	}
	env := sealRecord(t, alice, bob.Public(), Version,
		noteRecord(t, alice, bob, Version, body(t), []wire.Section{rawReplyChannel(`{"channel":"claude"}`)}))
	if _, _, err := Open(bob, env); err != nil {
		t.Fatalf("a good section: %v", err)
	}
}

// The rule is read only under the signature: a section that breaks it, in
// a record whose signature does not verify, is refused for the signature.
func TestAnUnsignedReplyChannelIsRefusedForItsSignature(t *testing.T) {
	alice, bob := pair(t)
	mallory := readers(t, 1)[0]
	broken := rawReplyChannel(`{"channel":"a/b"}`)
	env := sealRecord(t, mallory, bob.Public(), Version, noteRecord(t, alice, bob, Version, body(t), []wire.Section{broken}))
	if _, _, err := Open(bob, env); !errors.Is(err, ErrBadSender) {
		t.Fatalf("an unsigned reply channel: %v; want the signature's refusal", err)
	}
}

// A signed ask with a critical section this build does not know and a
// reply channel that breaks its rule is malformed, never one that needs a
// newer auu, so nothing kept as newer carries a name nobody checked.
func TestARecordThatNeedsANewerAuuIsHeldToItsReplyChannelFirst(t *testing.T) {
	alice, bob := pair(t)
	broken := rawReplyChannel(`{"channel":"a/b"}`)
	env := sealRecord(t, alice, bob.Public(), VersionCritical,
		noteRecord(t, alice, bob, VersionCritical, body(t), []wire.Section{later(true), broken}))
	inner, _, err := Open(bob, env)
	if inner != nil || !errors.Is(err, ErrMalformed) || errors.Is(err, wire.ErrNeedsNewer) {
		t.Fatalf("got %v, %v; want no record and malformed, never needs-newer", inner, err)
	}
}
