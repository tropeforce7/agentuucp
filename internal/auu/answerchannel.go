package auu

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/tropeforce7/agentuucp/internal/client"
	"github.com/tropeforce7/agentuucp/internal/identity"
	"github.com/tropeforce7/agentuucp/internal/message"
	"github.com/tropeforce7/agentuucp/internal/regular"
	"github.com/tropeforce7/agentuucp/internal/relayapi"
	"github.com/tropeforce7/agentuucp/internal/replychannel"
	"github.com/tropeforce7/agentuucp/internal/store"
)

// An answer goes to the channel its asker named.
//
// A message may say, under its signature, which channel of its sender's
// own mailbox an answer should go to (internal/replychannel). auu reply,
// auu serve and auu handle all answer through sendAnswer, which sends
// there, and to the asker's default when that channel will not take the
// answer: a channel is the asker's to close or delete between the ask and
// the answer, and an answer that is ready is worth more on default than
// nowhere.

// channelRefusal is a send the relay refused for the channel it was posted
// to, with nothing stored: the error a person reads, and the relay's code,
// which is what the fallback is decided by.
type channelRefusal struct {
	err  error
	code string
}

func (e *channelRefusal) Error() string { return e.err.Error() }
func (e *channelRefusal) Unwrap() error { return e.err }

// channelRefusalCode is the relay's code when err is its refusal of a post
// for the channel's own sake, each with the status the relay answers it
// under, and "" for every other error: no such channel, a channel outside
// its period, one that takes no streams, and one that takes nothing this
// large. channel-forwards is not among them: it is answered by a last hop
// to the hop before it, never to the sender.
func channelRefusalCode(err error) string {
	var httpErr *client.HTTPError
	if !errors.As(err, &httpErr) {
		return ""
	}
	switch {
	case httpErr.Status == http.StatusNotFound && httpErr.Code == relayapi.CodeNoSuchChannel,
		httpErr.Status == http.StatusForbidden && httpErr.Code == relayapi.CodeChannelClosed,
		httpErr.Status == http.StatusForbidden && httpErr.Code == relayapi.CodeChannelStreams,
		httpErr.Status == http.StatusRequestEntityTooLarge && httpErr.Code == relayapi.CodeChannelSize:
		return httpErr.Code
	}
	return ""
}

// asChannelRefusal wraps hinted, the sentence made of the relay's refusal
// raw, as a channelRefusal when raw is one, and gives hinted back
// otherwise.
func asChannelRefusal(raw, hinted error) error {
	if code := channelRefusalCode(raw); code != "" {
		return &channelRefusal{err: hinted, code: code}
	}
	return hinted
}

// whyRefused is this program's own words for a channel refusal's code,
// never the relay's: they go into a message and onto a terminal.
func whyRefused(code string) string {
	switch code {
	case relayapi.CodeNoSuchChannel:
		return "there is no such channel"
	case relayapi.CodeChannelClosed:
		return "that channel is not open"
	case relayapi.CodeChannelStreams:
		return "that channel takes no streams"
	case relayapi.CodeChannelSize:
		return "that channel takes nothing this large"
	}
	return "that channel would not take it"
}

// fallbackSentence is what an answer that went to default says of where
// it was asked for, in the asker's own second person. The name has passed
// the channel rule, which leaves no character a message's text refuses.
func fallbackSentence(channel, code string) string {
	return fmt.Sprintf("This answer is on your default channel: you asked for it on %q, and %s.", channel, whyRefused(code))
}

// defaultedFile is where a service that keeps its answer's seal marks that
// the asker's channel refused the answer and it goes to default: the
// relay's code, written before the first send to default. Every later
// attempt at the same answer reads it and sends to default at once, with
// the same words, so that the kept seal is the one posted again. Without
// it a retry would seal for the channel afresh, and an answer that had
// reached default with its acknowledgement lost would be followed by a
// second under another id.
func defaultedFile(sealed string) string {
	return strings.TrimSuffix(sealed, ".json") + ".default"
}

// defaulted reads a mark: whether there is one, and the code it holds. A
// mark that is there and holds anything but one of the four codes is still
// a mark, with no code, since what it says is only which words the answer
// carries; one that cannot be read is the error.
func defaulted(sealed string) (bool, string, error) {
	if sealed == "" {
		return false, "", nil
	}
	// Read as the kept seal beside it is read: a file of this program's
	// own, in a directory the handler and the script are never told of.
	data, err := regular.ReadFile(defaultedFile(sealed))
	if errors.Is(err, os.ErrNotExist) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	switch code := string(data); code {
	case relayapi.CodeNoSuchChannel, relayapi.CodeChannelClosed, relayapi.CodeChannelStreams, relayapi.CodeChannelSize:
		return true, code, nil
	}
	return true, "", nil
}

// replyChannelOf is the channel a received message asks to be answered on,
// "" for default: its reply-channel section held to the rule again here,
// since a record saved by an earlier release may carry one nobody checked.
func replyChannelOf(m *store.Stored) string {
	return replychannel.Of(m.Inner.Sections, m.Inner.Body.Type)
}

// sendAnswer is sendSealed for an answer to a message that asked to be
// answered on channel, "" for none. It sends there, and when the relay
// refuses the answer for that channel's own sake it sends to the asker's
// default instead, with note's account of the fallback added to the text
// when note is given, and says which sentence it added, or would have, in
// fellBack. Every other failure is the first send's own.
//
// An answer that goes by a path of relays names the channel and does not
// fall back: a channel is checked at the last hop, whose refusal comes
// back later as an undeliverable and never as this request's answer.
//
// A caller that keeps its seal (mode.sealed) has the fallback written
// down first (defaultedFile), so every attempt after it goes the same way.
// And it falls back only when no earlier attempt at the channel may have
// reached the relay (mode.posted): the relay judges the channel before it
// asks whether it holds the envelope already, so a refusal says nothing is
// stored by this request and nothing about one whose answer was lost. An
// answer that may be on the channel already is not sent to default as
// well; the refusal is then the answer's failure, as any other is.
func sendAnswer(s *store.Store, id *identity.Identity, r *store.Relay, recipient *identity.Public,
	body message.Body, attachments []string, mode sendMode, channel string,
	note func(text, sentence string) string) (out sentJSON, newThread bool, fellBack string, err error) {

	mode.channel = channel
	if channel == "" || len(mode.path) > 0 {
		out, newThread, err = sendSealed(s, id, r, recipient, body, attachments, mode)
		return out, newThread, "", err
	}
	marked, code, err := defaulted(mode.sealed)
	if err != nil {
		return sentJSON{}, false, "", err
	}
	if !marked {
		mayBeThere := false
		if mode.posted != "" {
			if _, lerr := os.Lstat(mode.posted); lerr == nil {
				mayBeThere = true
			} else if !errors.Is(lerr, os.ErrNotExist) {
				return sentJSON{}, false, "", lerr
			}
		}
		out, newThread, err = sendSealed(s, id, r, recipient, body, attachments, mode)
		var refused *channelRefusal
		if !errors.As(err, &refused) || mayBeThere {
			return out, newThread, "", err
		}
		code = refused.code
		if mode.sealed != "" {
			if err := keepSealed(defaultedFile(mode.sealed), []byte(code)); err != nil {
				return sentJSON{}, newThread, "", err
			}
		}
	}
	fellBack = fallbackSentence(channel, code)
	if note != nil {
		body.Text = note(body.Text, fellBack)
	}
	mode.channel = ""
	out, newThread, err = sendSealed(s, id, r, recipient, body, attachments, mode)
	return out, newThread, fellBack, err
}
