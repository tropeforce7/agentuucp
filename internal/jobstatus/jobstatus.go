// Package jobstatus is the two sections by which a caller asks a handle
// host for the state of the jobs it launched there, and is told.
//
// The request is an ordinary note to the host's default channel carrying
// the status-request section. A note is left alone by every service of a
// release before this one, and read by a person as a note that says what
// it is, so a host that does not answer status requests is not harmed by
// one. The answer is an ordinary reply on the note's thread carrying the
// status-answer section, with the same list in its text for a reader that
// does not know the section. Neither is ever critical.
//
// What an answer says of a job is what its asker could mostly work out
// from the replies they were sent: the ask's own ids, where it was sent,
// how far it has got and when. It says nothing of a route's name, of a
// queue, or of anybody else's job; which jobs are whose is the host's to
// decide, from the verified sender it wrote down when it took each one.
//
// The package imports only the channel, message and wire rules the
// sections are built from, so the one rule is the same at both ends.
package jobstatus

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tropeforce7/agentuucp/internal/channels"
	"github.com/tropeforce7/agentuucp/internal/message"
	"github.com/tropeforce7/agentuucp/internal/wire"
)

const (
	// RequestName and AnswerName are the two sections. Each is known on a
	// message alone: a request and an answer are always envelopes.
	RequestName = "status-request"
	AnswerName  = "status-answer"

	// MaxIDs is the most jobs one request may name, and MaxJobs the most
	// one answer lists.
	MaxIDs  = 50
	MaxJobs = 50

	// MaxRequestBytes caps a request's data before it is decoded. Fifty
	// ids of 32 characters, quoted and separated, with the object's own
	// ten bytes are 1,759 bytes compactly; the cap leaves room for the
	// same indented. A test holds the figure against the encoder.
	MaxRequestBytes = 4096

	// MaxAnswerBytes caps an answer's data before it is decoded. A job at
	// its largest, a channel name of 64 bytes each written as six, is 722
	// bytes compactly, so fifty are under 37 KiB with the object's own
	// bytes; the cap leaves room for the same indented. A test holds the
	// figure against the encoder.
	MaxAnswerBytes = 96 << 10

	// MaxAttempt and MaxMore bound the two counts an answer carries, so
	// that a reader has a range to hold them to: no job has run this many
	// times, and no host holds this many jobs of one asker's.
	MaxAttempt = 1 << 20
	MaxMore    = 1 << 30

	// RequestSubject and RequestSentence are a request's subject and
	// text: what a reader that does not know the section reads.
	RequestSubject  = "job status"
	RequestSentence = "A request for the status of the sender's jobs on this host."
)

// The states an answer may give a job: the eight a handle job is in, and
// unknown, for an id the asker named that is no job of theirs. Unknown is
// the one word for a job that is somebody else's and for one that is
// nobody's, so that an id tells its asker nothing about another's work.
const (
	StateQueued      = "queued"
	StatePreparing   = "preparing"
	StateRunning     = "running"
	StateSucceeded   = "succeeded"
	StateFailed      = "failed"
	StateInterrupted = "interrupted"
	StateSkipped     = "skipped"
	StateRemoved     = "removed"
	StateUnknown     = "unknown"
)

// Who skipped a skipped job.
const (
	ByFirstStart = "first-start"
	ByOperator   = "operator"
)

func init() {
	wire.Register(RequestName, wire.OnMessage)
	wire.Register(AnswerName, wire.OnMessage)
}

// Request is the request's data: the asks whose jobs are asked about, by
// message id, or none for the asker's most recent. The key is always
// written.
type Request struct {
	IDs []string `json:"ids"`
}

// Answer is the answer's data: the jobs, and how many more of the asker's
// the host holds that this answer leaves out. Both keys are always
// written.
type Answer struct {
	Jobs []Job `json:"jobs"`
	More int   `json:"more"`
}

// Job is one job as its asker is told of it. ID is the ask's message id,
// Thread its thread and Channel the channel of the host's it was sent to.
// Review says a failed job waits for the host's operator. By says who
// skipped a skipped one. Attempt is the number of the attempt the state
// is about, 0 for a job that has not run. The three times are the host's
// own clock, zero where the thing has not happened, and Reply is the id of
// the reply the job was sent, empty until one went. A job in state
// unknown carries its id and nothing else.
type Job struct {
	ID      string    `json:"id"`
	Thread  string    `json:"thread"`
	Channel string    `json:"channel"`
	State   string    `json:"state"`
	Review  bool      `json:"review"`
	By      string    `json:"by"`
	Attempt int       `json:"attempt"`
	Arrived time.Time `json:"arrived"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended"`
	Reply   string    `json:"reply"`
}

// ErrForm is a status section that breaks its rule.
var ErrForm = errors.New("the status section is malformed")

// ValidIDs is the rule for the ids a request names, which a writer runs
// on what a person typed before anything is built: at most MaxIDs, each a
// message id, none twice.
func ValidIDs(ids []string) error {
	if len(ids) > MaxIDs {
		return fmt.Errorf("%d ids, at most %d", len(ids), MaxIDs)
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if err := message.ValidID(id); err != nil {
			return errors.New("an id that is not a message id")
		}
		if seen[id] {
			return errors.New("an id named twice")
		}
		seen[id] = true
	}
	return nil
}

// CheckRequest is the rule for a request's data, in its order: the size
// before anything is decoded, the strict decode, and the ids.
func CheckRequest(data []byte) (Request, error) {
	if len(data) > MaxRequestBytes {
		return Request{}, fmt.Errorf("%w: a request of %d bytes, over the %d it may be", ErrForm, len(data), MaxRequestBytes)
	}
	var req Request
	if err := wire.Decode(data, &req); err != nil {
		return Request{}, fmt.Errorf("%w: %v", ErrForm, err)
	}
	if err := ValidIDs(req.IDs); err != nil {
		return Request{}, fmt.Errorf("%w: a request with %v", ErrForm, err)
	}
	return req, nil
}

// RequestSection builds the request's section for the ids given, held to
// the rule.
func RequestSection(ids []string) (wire.Section, error) {
	if ids == nil {
		ids = []string{}
	}
	data, err := json.Marshal(Request{IDs: ids})
	if err != nil {
		return wire.Section{}, err
	}
	if _, err := CheckRequest(data); err != nil {
		return wire.Section{}, err
	}
	return wire.Section{Name: RequestName, Critical: false, Data: data}, nil
}

// RequestBody is a request's body: a note that opens a thread, with the
// fixed subject and sentence. The thread is the sender's to give.
func RequestBody(thread string) message.Body {
	return message.Body{Type: message.TypeNote, Subject: RequestSubject, Thread: thread, Text: RequestSentence}
}

// CheckRequestSections finds the request's section in a list that has
// passed wire.Check and holds it to the rule and to the message it is on:
// never critical, on a note that answers nothing and carries no
// attachment. A list without it passes, and nil is returned.
func CheckRequestSections(sections []wire.Section, body message.Body) (*Request, error) {
	for _, s := range sections {
		if s.Name != RequestName {
			continue
		}
		if s.Critical {
			return nil, fmt.Errorf("%w: a request is marked critical, and it never is", ErrForm)
		}
		if body.Type != message.TypeNote {
			return nil, fmt.Errorf("%w: a request is on a message of type %s, and only a note carries one", ErrForm, body.Type)
		}
		if body.InReplyTo != "" {
			return nil, fmt.Errorf("%w: a request answers another message", ErrForm)
		}
		if len(body.Attachments) > 0 {
			return nil, fmt.Errorf("%w: a request carries an attachment", ErrForm)
		}
		req, err := CheckRequest(s.Data)
		if err != nil {
			return nil, err
		}
		return &req, nil
	}
	return nil, nil
}

// validState says a state is one of the nine.
func validState(state string) bool {
	switch state {
	case StateQueued, StatePreparing, StateRunning, StateSucceeded, StateFailed,
		StateInterrupted, StateSkipped, StateRemoved, StateUnknown:
		return true
	}
	return false
}

// valid is the rule for one job: an id, a state of the nine, and then
// either nothing else, for unknown, or a thread, a channel, review on a
// failed job alone, a skipper on a skipped job alone, an attempt in its
// range and a reply that is a message id or none. The times are the
// host's word, shown as such and compared with nothing.
func (j Job) valid() error {
	if message.ValidID(j.ID) != nil {
		return errors.New("a job whose id is not a message id")
	}
	if !validState(j.State) {
		return errors.New("a job in a state that is not a job's")
	}
	if j.State == StateUnknown {
		if j.Thread != "" || j.Channel != "" || j.Review || j.By != "" || j.Attempt != 0 ||
			!j.Arrived.IsZero() || !j.Started.IsZero() || !j.Ended.IsZero() || j.Reply != "" {
			return errors.New("an unknown job that says more than its id")
		}
		return nil
	}
	if message.ValidID(j.Thread) != nil {
		return errors.New("a job whose thread is not a message id")
	}
	if err := channels.ValidName(j.Channel); err != nil {
		return errors.New("a job whose channel is not a channel's name")
	}
	if j.Review && j.State != StateFailed {
		return errors.New("a job in review that has not failed")
	}
	switch {
	case j.By != "" && j.By != ByFirstStart && j.By != ByOperator:
		return errors.New("a job skipped by nobody a job is skipped by")
	case (j.By != "") != (j.State == StateSkipped):
		return errors.New("a job whose skipper and state disagree")
	}
	if j.Attempt < 0 || j.Attempt > MaxAttempt {
		return fmt.Errorf("a job on attempt %d, outside 0 to %d", j.Attempt, MaxAttempt)
	}
	if j.Reply != "" && message.ValidID(j.Reply) != nil {
		return errors.New("a job whose reply is not a message id")
	}
	return nil
}

// CheckAnswer is the rule for an answer's data, in its order: the size
// before anything is decoded, the strict decode, the count of jobs, each
// job, no id twice, and the count left out.
func CheckAnswer(data []byte) (Answer, error) {
	if len(data) > MaxAnswerBytes {
		return Answer{}, fmt.Errorf("%w: an answer of %d bytes, over the %d it may be", ErrForm, len(data), MaxAnswerBytes)
	}
	var ans Answer
	if err := wire.Decode(data, &ans); err != nil {
		return Answer{}, fmt.Errorf("%w: %v", ErrForm, err)
	}
	if len(ans.Jobs) > MaxJobs {
		return Answer{}, fmt.Errorf("%w: an answer with %d jobs, at most %d", ErrForm, len(ans.Jobs), MaxJobs)
	}
	seen := make(map[string]bool, len(ans.Jobs))
	for _, j := range ans.Jobs {
		if err := j.valid(); err != nil {
			return Answer{}, fmt.Errorf("%w: an answer with %v", ErrForm, err)
		}
		if seen[j.ID] {
			return Answer{}, fmt.Errorf("%w: an answer with a job twice", ErrForm)
		}
		seen[j.ID] = true
	}
	if ans.More < 0 || ans.More > MaxMore {
		return Answer{}, fmt.Errorf("%w: an answer leaving out %d jobs, outside 0 to %d", ErrForm, ans.More, MaxMore)
	}
	return ans, nil
}

// AnswerSection builds the answer's section, held to the rule.
func AnswerSection(ans Answer) (wire.Section, error) {
	if ans.Jobs == nil {
		ans.Jobs = []Job{}
	}
	data, err := json.Marshal(ans)
	if err != nil {
		return wire.Section{}, err
	}
	if _, err := CheckAnswer(data); err != nil {
		return wire.Section{}, err
	}
	return wire.Section{Name: AnswerName, Critical: false, Data: data}, nil
}

// CheckAnswerSections finds the answer's section in a list that has
// passed wire.Check and holds it to the rule and to the message it is on:
// never critical, on a reply that answers a message and carries no
// attachment. A list without it passes, and nil is returned.
func CheckAnswerSections(sections []wire.Section, body message.Body) (*Answer, error) {
	for _, s := range sections {
		if s.Name != AnswerName {
			continue
		}
		if s.Critical {
			return nil, fmt.Errorf("%w: an answer is marked critical, and it never is", ErrForm)
		}
		if body.Type != message.TypeReply || body.InReplyTo == "" {
			return nil, fmt.Errorf("%w: an answer is not on a reply to a message", ErrForm)
		}
		if len(body.Attachments) > 0 {
			return nil, fmt.Errorf("%w: an answer carries an attachment", ErrForm)
		}
		ans, err := CheckAnswer(s.Data)
		if err != nil {
			return nil, err
		}
		return &ans, nil
	}
	return nil, nil
}

// stamp is a time as an answer's text writes it, UTC to the second.
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Line is one job as a line of text: its id, its state with what
// qualifies it, and what has happened to it and when. It is what an
// answer's text carries for a reader without the section, and what auu
// jobs prints. Every word in it is this program's or has passed the
// rule, and a caller that prints it to a terminal escapes it all the same.
func (j Job) Line() string {
	if j.State == StateUnknown {
		return j.ID + " unknown"
	}
	var b strings.Builder
	b.WriteString(j.ID + " " + j.State)
	switch {
	case j.Review:
		b.WriteString(" (in review)")
	case j.By != "":
		b.WriteString(" (by " + j.By + ")")
	}
	fmt.Fprintf(&b, " on %q", j.Channel)
	if j.Attempt > 0 {
		fmt.Fprintf(&b, " attempt %d", j.Attempt)
	}
	if !j.Arrived.IsZero() {
		b.WriteString(" arrived " + stamp(j.Arrived))
	}
	if !j.Started.IsZero() {
		b.WriteString(" started " + stamp(j.Started))
	}
	if !j.Ended.IsZero() {
		b.WriteString(" ended " + stamp(j.Ended))
	}
	if j.Reply != "" {
		b.WriteString(" reply " + j.Reply)
	}
	return b.String()
}

// Text is an answer as text: a first line saying how many jobs, one line
// for each, and a last line when the host holds more of the asker's than
// it lists.
func (ans Answer) Text() string {
	var b strings.Builder
	switch n := len(ans.Jobs); n {
	case 0:
		b.WriteString("handle: no jobs")
	case 1:
		b.WriteString("handle: 1 job")
	default:
		fmt.Fprintf(&b, "handle: %d jobs", n)
	}
	for _, j := range ans.Jobs {
		b.WriteString("\n" + j.Line())
	}
	if ans.More > 0 {
		fmt.Fprintf(&b, "\nand %d more, older; name a job's message id to ask about it", ans.More)
	}
	return b.String()
}
