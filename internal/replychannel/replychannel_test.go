package replychannel_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/tropeforce7/agentuucp/internal/channels"
	"github.com/tropeforce7/agentuucp/internal/message"
	"github.com/tropeforce7/agentuucp/internal/relayapi"
	"github.com/tropeforce7/agentuucp/internal/replychannel"
	"github.com/tropeforce7/agentuucp/internal/wire"
)

// The name's rule is the channel-name rule and one more: default is said
// by naming nothing, so the two agree on every name but that one.
func TestTheNameIsAChannelNameAndNeverDefault(t *testing.T) {
	for name, n := range map[string]string{
		"a plain name":      "claude",
		"with a space":      "bug reports",
		"at the cap":        strings.Repeat("a", relayapi.MaxChannelNameBytes),
		"one past the cap":  strings.Repeat("a", relayapi.MaxChannelNameBytes+1),
		"empty":             "",
		"a slash":           "a/b",
		"a backslash":       `a\b`,
		"dot dot":           "..",
		"an ESC":            "a\x1bb",
		"a newline":         "a\nb",
		"not UTF-8":         "a\xffb",
		"trailing space":    "a ",
		"Default in a case": "Default",
	} {
		got, want := replychannel.ValidChannel(n), channels.ValidName(n)
		if (got == nil) != (want == nil) {
			t.Errorf("%s: the section's rule says %v and the channel's %v", name, got, want)
		}
	}
	if channels.ValidName(channels.Default) != nil {
		t.Fatal("default is not a channel name; the test below shows nothing")
	}
	if err := replychannel.ValidChannel(channels.Default); err == nil || !strings.Contains(err.Error(), "naming no reply channel") {
		t.Fatalf("default as a reply channel: %v", err)
	}
}

// The data's rule, in its order: over the cap is refused before any
// decode, so a body that would also fail the decode is refused for its
// size; then the strict decode; then the name.
func TestAReplyChannelSectionIsHeldToItsRule(t *testing.T) {
	if name, err := replychannel.Check([]byte(`{"channel":"claude"}`)); err != nil || name != "claude" {
		t.Fatalf("a good section: %q, %v", name, err)
	}
	atCap := `{"channel":"` + strings.Repeat("a", relayapi.MaxChannelNameBytes) + `"}`
	if _, err := replychannel.Check([]byte(atCap)); err != nil {
		t.Fatalf("a name at its cap: %v", err)
	}
	// Exactly at the size cap and one byte over, the padding being white
	// space the decoder takes, so that only the size differs.
	pad := func(n int) []byte {
		return []byte(`{"channel":"claude"}` + strings.Repeat(" ", n-len(`{"channel":"claude"}`)))
	}
	if _, err := replychannel.Check(pad(replychannel.MaxSectionBytes)); err != nil {
		t.Fatalf("a section of exactly %d bytes: %v", replychannel.MaxSectionBytes, err)
	}
	if _, err := replychannel.Check(pad(replychannel.MaxSectionBytes + 1)); !errors.Is(err, replychannel.ErrForm) ||
		!strings.Contains(err.Error(), "over the 512 it may be") {
		t.Fatalf("a section one byte over: %v", err)
	}
	for _, c := range []struct{ name, data, want string }{
		{"over its cap and not JSON", strings.Repeat("x", replychannel.MaxSectionBytes+1), "over the 512 it may be"},
		{"a field it does not have", `{"channel":"claude","colour":"blue"}`, `unknown field "colour"`},
		{"the key in another case", `{"Channel":"claude"}`, "Channel"},
		{"the key twice", `{"channel":"claude","channel":"codex"}`, "channel"},
		{"not an object", `["claude"]`, "cannot unmarshal array"},
		{"null", `null`, "name is empty"},
		{"no name", `{}`, "name is empty"},
		{"an empty name", `{"channel":""}`, "name is empty"},
		{"a number", `{"channel":7}`, "cannot unmarshal number"},
		{"default", `{"channel":"default"}`, "naming no reply channel"},
		{"a name one byte over", `{"channel":"` + strings.Repeat("a", relayapi.MaxChannelNameBytes+1) + `"}`, "at most 64"},
		{"a name with ESC", `{"channel":"a\u001bb"}`, "name contains"},
		{"a name with a slash", `{"channel":"a/b"}`, `name contains "/"`},
		{"dot dot", `{"channel":".."}`, "name"},
		{"trailing data", `{"channel":"claude"} x`, "trailing"},
	} {
		_, err := replychannel.Check([]byte(c.data))
		if !errors.Is(err, replychannel.ErrForm) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want the form's refusal saying %q", c.name, err, c.want)
		}
	}
}

// MaxSectionBytes is above the largest section a writer can make for a
// valid name: a name at its cap each of whose bytes encoding/json writes
// as six, compactly 398 bytes, and a few more indented. Section builds
// that largest one.
func TestMaxSectionBytesHoldsTheLargestSection(t *testing.T) {
	name := strings.Repeat("&", relayapi.MaxChannelNameBytes)
	s, err := replychannel.Section(name)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Data) != 398 {
		t.Errorf("the largest section is %d bytes compactly; the constant's comment says 398", len(s.Data))
	}
	indented, err := json.MarshalIndent(replychannel.ReplyChannel{Channel: name}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if len(indented) > replychannel.MaxSectionBytes {
		t.Errorf("the largest section indented is %d bytes, over the cap of %d", len(indented), replychannel.MaxSectionBytes)
	}
	if got, err := replychannel.Check(indented); err != nil || got != name {
		t.Errorf("the largest section indented: %v", err)
	}
}

// Section writes what Check reads, never critical, and refuses what the
// rule refuses before a section exists.
func TestSectionBuildsWhatCheckReads(t *testing.T) {
	s, err := replychannel.Section("claude")
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != replychannel.SectionName || s.Critical || string(s.Data) != `{"channel":"claude"}` {
		t.Fatalf("the section: %+v %s", s, s.Data)
	}
	if err := wire.Check([]wire.Section{s}); err != nil {
		t.Fatalf("the section in a list: %v", err)
	}
	for _, bad := range []string{"", "default", "a/b", strings.Repeat("a", relayapi.MaxChannelNameBytes+1)} {
		if _, err := replychannel.Section(bad); !errors.Is(err, replychannel.ErrForm) {
			t.Errorf("Section(%q): %v; want the form's refusal", bad, err)
		}
	}
}

// The section is held to the message it is on: never critical, and on an
// ask, a reply or a note alone. A list without it is default.
func TestTheSectionIsHeldToItsMessage(t *testing.T) {
	good, err := replychannel.Section("claude")
	if err != nil {
		t.Fatal(err)
	}
	other := wire.Section{Name: "something-else", Data: json.RawMessage(`{"channel":"default"}`)}
	for _, typ := range []string{message.TypeAsk, message.TypeReply, message.TypeNote} {
		if name, err := replychannel.CheckSections([]wire.Section{other, good}, typ); err != nil || name != "claude" {
			t.Errorf("on a %s: %q, %v", typ, name, err)
		}
	}
	for _, typ := range []string{message.TypeAck, message.TypeKnock, message.TypeVouch, message.TypeVouchAsk, "", "ASK"} {
		if _, err := replychannel.CheckSections([]wire.Section{good}, typ); !errors.Is(err, replychannel.ErrForm) ||
			!strings.Contains(err.Error(), "only an ask, a reply or a note carries one") {
			t.Errorf("on a message of type %q: %v", typ, err)
		}
	}
	if name, err := replychannel.CheckSections(nil, message.TypeKnock); err != nil || name != "" {
		t.Errorf("no section, on a knock: %q, %v", name, err)
	}
	if name, err := replychannel.CheckSections([]wire.Section{other}, message.TypeAsk); err != nil || name != "" {
		t.Errorf("another section alone: %q, %v", name, err)
	}
	critical := good
	critical.Critical = true
	if _, err := replychannel.CheckSections([]wire.Section{critical}, message.TypeAsk); !errors.Is(err, replychannel.ErrForm) ||
		!strings.Contains(err.Error(), "marked critical") {
		t.Errorf("a critical section: %v", err)
	}
	bad := wire.Section{Name: replychannel.SectionName, Data: json.RawMessage(`{"channel":"a/b"}`)}
	if _, err := replychannel.CheckSections([]wire.Section{bad}, message.TypeAsk); !errors.Is(err, replychannel.ErrForm) {
		t.Errorf("a section that breaks the rule: %v", err)
	}
}

// Of is what an answerer reads of a saved record: the name of a section
// that passes, and default for none, for one that breaks the rule, for a
// critical one and for one on a message that carries none, since a release
// before this one kept a section of this name whatever it said.
func TestOfReadsASavedRecordsSectionOrDefault(t *testing.T) {
	good, _ := replychannel.Section("claude")
	critical := good
	critical.Critical = true
	for _, c := range []struct {
		name     string
		sections []wire.Section
		typ      string
		want     string
	}{
		{"a good section", []wire.Section{good}, message.TypeAsk, "claude"},
		{"none", nil, message.TypeAsk, ""},
		{"a bad name", []wire.Section{{Name: replychannel.SectionName, Data: json.RawMessage(`{"channel":"../x"}`)}}, message.TypeAsk, ""},
		{"default written out", []wire.Section{{Name: replychannel.SectionName, Data: json.RawMessage(`{"channel":"default"}`)}}, message.TypeAsk, ""},
		{"not JSON", []wire.Section{{Name: replychannel.SectionName, Data: json.RawMessage(`claude`)}}, message.TypeAsk, ""},
		{"critical", []wire.Section{critical}, message.TypeAsk, ""},
		{"on a knock", []wire.Section{good}, message.TypeKnock, ""},
	} {
		if got := replychannel.Of(c.sections, c.typ); got != c.want {
			t.Errorf("%s: %q; want %q", c.name, got, c.want)
		}
	}
}

// The section is known where an ask may be read, on a message and on a
// stream's manifest, and nowhere else.
func TestTheSectionIsKnownOnAMessageAndAManifest(t *testing.T) {
	if !wire.Known(replychannel.SectionName, wire.OnMessage) || !wire.Known(replychannel.SectionName, wire.OnManifest) {
		t.Fatal("the section is not known on a message and a manifest")
	}
	if wire.Known(replychannel.SectionName, wire.OnRequest) || wire.Known(replychannel.SectionName, wire.OnAnswer) {
		t.Fatal("the section is known on a request or an answer")
	}
}
