package stream

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/tropeforce7/agentuucp/internal/replychannel"
	"github.com/tropeforce7/agentuucp/internal/wire"
)

// A stream built with a reply channel opens with the name under the
// manifest's signature: the section is known on a manifest, so it is read
// and never one this build ignores.
func TestAStreamCarriesAReplyChannelUnderTheSignature(t *testing.T) {
	from, to := pair(t)
	sec, err := replychannel.Section("claude")
	if err != nil {
		t.Fatal(err)
	}
	_, header, chunk0 := sealedWith(t, from, to, []wire.Section{sec})
	opened, err := OpenManifest(to, header, chunk0)
	if err != nil {
		t.Fatal(err)
	}
	if name, err := replychannel.CheckSections(opened.Manifest.Sections, opened.Manifest.Body.Type); err != nil || name != "claude" {
		t.Fatalf("the opened manifest's reply channel: %q, %v", name, err)
	}
	known, ignored, err := wire.Sort(opened.Manifest.Sections, wire.OnManifest)
	if err != nil || len(known) != 1 || len(ignored) != 0 {
		t.Fatalf("the section sorted as known %d, ignored %d, %v; want it known on a manifest", len(known), len(ignored), err)
	}
}

// The builder holds the section to its rule before a manifest exists.
func TestTheManifestBuilderHoldsAReplyChannel(t *testing.T) {
	from, to := pair(t)
	src := source("a.txt", []byte("payload"))
	for name, data := range map[string]string{
		"default written out":  `{"channel":"default"}`,
		"a name with a slash":  `{"channel":"a/b"}`,
		"a name one byte over": `{"channel":"` + strings.Repeat("a", 65) + `"}`,
		"over its cap":         `"` + strings.Repeat("a", replychannel.MaxSectionBytes) + `"`,
	} {
		bad := wire.Section{Name: replychannel.SectionName, Data: json.RawMessage(data)}
		m, err := BuildManifestSections(from, to.Public(), strings.Repeat("a", 32), body(), []Source{src}, MinChunkSize, []wire.Section{bad})
		if m != nil || !errors.Is(err, ErrForm) {
			t.Errorf("%s: built %v, %v; want nothing built and the form's refusal", name, m != nil, err)
		}
	}
}

// OpenManifest holds the section to the rule once the signature has
// verified: a manifest sealed by hand, past the builder, whose section
// breaks it is refused as malformed and nothing is handed back.
func TestAManifestWhoseReplyChannelBreaksTheRuleIsRefused(t *testing.T) {
	from, to := pair(t)
	good, _ := replychannel.Section("claude")
	m, _, _ := sealedWith(t, from, to, []wire.Section{good})
	for name, data := range map[string]string{
		"default written out":   `{"channel":"default"}`,
		"a name that is a path": `{"channel":"../../etc"}`,
		"a name one byte over":  `{"channel":"` + strings.Repeat("a", 65) + `"}`,
		"over its cap":          `"` + strings.Repeat("a", replychannel.MaxSectionBytes) + `"`,
	} {
		forged := *m
		forged.Sections = []wire.Section{{Name: replychannel.SectionName, Data: json.RawMessage(data)}}
		header, chunk0 := sealManifestByHand(t, from, to, &forged)
		opened, err := OpenManifest(to, header, chunk0)
		if opened != nil || !errors.Is(err, ErrForm) {
			t.Errorf("%s: opened %v, %v; want nothing and the form's refusal", name, opened != nil, err)
		}
	}
	header, chunk0 := sealManifestByHand(t, from, to, m)
	if _, err := OpenManifest(to, header, chunk0); err != nil {
		t.Fatalf("the same manifest with a good section, sealed by hand: %v", err)
	}
}

// The rule is read only under the signature: a manifest whose section
// breaks it, signed by somebody other than its sender, is refused for the
// signature and never for the section.
func TestAnUnsignedReplyChannelOnAStreamIsRefusedForItsSignature(t *testing.T) {
	from, to := pair(t)
	mallory, _ := pair(t)
	good, _ := replychannel.Section("claude")
	m, _, _ := sealedWith(t, from, to, []wire.Section{good})
	forged := *m
	forged.Sections = []wire.Section{{Name: replychannel.SectionName, Data: json.RawMessage(`{"channel":"a/b"}`)}}
	header, chunk0 := sealManifestByHand(t, mallory, to, &forged)
	opened, err := OpenManifest(to, header, chunk0)
	if opened != nil || !errors.Is(err, ErrSignature) || errors.Is(err, ErrForm) {
		t.Fatalf("signed by mallory with a section that breaks the rule: %v, %v; want the signature refused", opened != nil, err)
	}
}
