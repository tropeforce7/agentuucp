// Package replychannel is the section a message carries to say which
// channel of its sender's own mailbox an answer should go to.
//
// A channel is the receiver's sorting, and a message says only which of
// the recipient's it is for. A sender who reads one channel of their own,
// an agent among several in one mailbox, had to be answered on it by
// convention: whoever answered was told the name in the message's words.
// The section says it under the signature, so that auu reply, auu serve
// and auu handle answer there without being told.
//
// A reader that does not know the section answers on default, which is
// where every answer went before it, so reading without it does not
// mislead and the section is never critical.
//
// The package imports only the channel, message and wire rules the section
// is built from, so the one rule is the same where a message is sealed and
// where it is read.
package replychannel

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/tropeforce7/agentuucp/internal/channels"
	"github.com/tropeforce7/agentuucp/internal/message"
	"github.com/tropeforce7/agentuucp/internal/wire"
)

// SectionName is the section's name. It is known on a message and on a
// stream's manifest, since either may be an ask.
const SectionName = "reply-channel"

// MaxSectionBytes caps the section's data before it is decoded. A channel
// name is at most relayapi.MaxChannelNameBytes bytes, 64, and the most a
// writer can spend on one byte of a valid name is six, as encoding/json
// writes "&" (the channel rule refuses "<" and ">"); with the object's own 14 that is 398 bytes, and the cap
// leaves room above it. A test holds the figure against the encoder.
const MaxSectionBytes = 512

func init() {
	wire.Register(SectionName, wire.OnMessage|wire.OnManifest)
}

// ReplyChannel is the section's data: the channel of the sender's own
// mailbox that an answer goes to. It is never default, which is said by
// carrying no section, so that default has one spelling.
type ReplyChannel struct {
	Channel string `json:"channel"`
}

// ErrForm is a reply-channel section that breaks the rule.
var ErrForm = errors.New("the reply-channel section is malformed")

// ValidChannel is the rule for the name alone, which a writer runs on what
// a person typed before anything is built: the channel-name rule, and not
// default.
func ValidChannel(name string) error {
	if err := channels.ValidName(name); err != nil {
		return err
	}
	if name == channels.Default {
		return fmt.Errorf("name is %s, which is said by naming no reply channel", channels.Default)
	}
	return nil
}

// Check is the rule for the section's data, in its order: the size before
// anything is decoded, the strict decode, and the name.
func Check(data []byte) (string, error) {
	if len(data) > MaxSectionBytes {
		return "", fmt.Errorf("%w: %d bytes, over the %d it may be", ErrForm, len(data), MaxSectionBytes)
	}
	var rc ReplyChannel
	if err := wire.Decode(data, &rc); err != nil {
		return "", fmt.Errorf("%w: %v", ErrForm, err)
	}
	if err := ValidChannel(rc.Channel); err != nil {
		return "", fmt.Errorf("%w: its %v", ErrForm, err)
	}
	return rc.Channel, nil
}

// Section builds the section for a channel, held to the rule.
func Section(channel string) (wire.Section, error) {
	data, err := json.Marshal(ReplyChannel{Channel: channel})
	if err != nil {
		return wire.Section{}, err
	}
	if _, err := Check(data); err != nil {
		return wire.Section{}, err
	}
	return wire.Section{Name: SectionName, Critical: false, Data: data}, nil
}

// carries says a message of this type may carry the section: the three a
// person or a service answers. A knock comes from somebody with no channel
// the receiver knows of, and a vouch and its question are answered by
// nobody's reply.
func carries(bodyType string) bool {
	switch bodyType {
	case message.TypeAsk, message.TypeReply, message.TypeNote:
		return true
	}
	return false
}

// CheckSections finds the section in a list that has passed wire.Check and
// holds it to the rule and to the message it is on: never critical, and on
// an ask, a reply or a note alone. A list without it passes, and the empty
// name is returned, which is default. It runs where a message is sealed,
// before anything is signed, and where one is opened, once the signature
// has verified.
func CheckSections(sections []wire.Section, bodyType string) (string, error) {
	for _, s := range sections {
		if s.Name != SectionName {
			continue
		}
		if s.Critical {
			return "", fmt.Errorf("%w: it is marked critical, and it never is", ErrForm)
		}
		if !carries(bodyType) {
			return "", fmt.Errorf("%w: it is on a message of type %s, and only an ask, a reply or a note carries one", ErrForm, bodyType)
		}
		return Check(s.Data)
	}
	return "", nil
}

// Of is the reply channel of a saved record, for whoever answers it: the
// name when the record carries a section that passes CheckSections, and
// the empty name, default, for a record with none or with one that does
// not pass. A saved record is not held to the rule where it is loaded,
// since a release before this one kept a section of this name as one it
// did not know, whatever it said; so the answerer runs the rule here, and
// a section that fails it sends the answer where it went before there was
// one.
func Of(sections []wire.Section, bodyType string) string {
	name, err := CheckSections(sections, bodyType)
	if err != nil {
		return ""
	}
	return name
}
