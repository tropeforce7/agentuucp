package auu

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tropeforce7/agentuucp/internal/channels"
	"github.com/tropeforce7/agentuucp/internal/identity"
	"github.com/tropeforce7/agentuucp/internal/jobstatus"
	"github.com/tropeforce7/agentuucp/internal/message"
	"github.com/tropeforce7/agentuucp/internal/store"
	"github.com/tropeforce7/agentuucp/internal/wire"
)

// A caller asks handle for the state of its jobs.
//
// A status request is a note on the default channel carrying the
// status-request section (internal/jobstatus). handle answers each with
// one reply listing the jobs whose verified sender, as the ledger wrote it
// down at admission, is the request's own, and nobody else's. The request
// is in the inbox, so its sender is a peer; a stranger's is in quarantine
// and is never seen here.
//
// What a request costs the host is one sealed reply, so the cost is
// bounded: of several requests one sender has waiting at a pass the newest
// is answered and the others are written down as superseded, and no sender
// is answered more than handleStatusPerHour times in an hour.
//
// The answers are written down in a file of their own, handle/status.json,
// and never in the ledger, whose format a release before this one reads.

const (
	// handleStatusFile is the record's name under the handle directory,
	// and handleStatusDir the directory an answer's seal is kept in until
	// it is recorded, one directory to a request.
	handleStatusFile = "status.json"
	handleStatusDir  = "status"

	handleStatusV = 1

	// handleStatusPerHour is the most answers one sender is sent in any
	// hour.
	handleStatusPerHour = 60
)

// How a request ended. One that is being answered, its send failed and
// due again, has no outcome yet.
const (
	statusAnswered   = "answered"
	statusSuperseded = "superseded"
	statusOverBudget = "over-budget"
	statusFailed     = "failed"
)

// handleStatusPoll is how often, while jobs run, the service fetches and
// answers the status requests that have arrived: a request about a job
// that takes an hour is worth answering within the hour.
var handleStatusPoll = serveInterval

// handleStatusRecord is the file.
type handleStatusRecord struct {
	V        int                           `json:"v"`
	Requests map[string]*handleStatusEntry `json:"requests"`

	path string
}

// handleStatusEntry is one request, keyed in the record by its message id.
// From is its verified sender and At when it was settled, by this
// machine's clock; Reply is the answer's id once sent. Failures and Tried
// are the sends of its answer that did not get through.
type handleStatusEntry struct {
	From     string    `json:"from"`
	Outcome  string    `json:"outcome"`
	At       time.Time `json:"at"`
	Reply    string    `json:"reply"`
	Failures int       `json:"failures"`
	Tried    time.Time `json:"tried"`
}

// handleStatusRefusal is the end of every sentence that refuses the file.
const handleStatusRefusal = "it is the record of the status requests handle has answered, so fix it or move it aside " +
	"knowing that every status request still in the inbox is then answered again"

// loadHandleStatus reads the record, or gives an empty one. A file that is
// there and will not read, or that breaks a rule, is refused by name and
// never replaced, as the ledger is: a fresh one would answer every request
// in the inbox again.
func loadHandleStatus(path string) (*handleStatusRecord, error) {
	rec := &handleStatusRecord{V: handleStatusV, Requests: map[string]*handleStatusEntry{}, path: path}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return rec, nil
	}
	if err != nil {
		return nil, err
	}
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("%s %s; %s", path, fmt.Sprintf(format, a...), handleStatusRefusal)
	}
	if err := wire.Decode(data, rec); err != nil {
		return nil, fmt.Errorf("%s will not read (%v); %s", path, err, handleStatusRefusal)
	}
	if rec.V != handleStatusV {
		return nil, fmt.Errorf("%s is version %d; this %s writes version %d", path, rec.V, prog, handleStatusV)
	}
	rec.path = path
	if rec.Requests == nil {
		rec.Requests = map[string]*handleStatusEntry{}
	}
	for id, e := range rec.Requests {
		if e == nil {
			return nil, refuse("has no entry under %q", id)
		}
		// A request's id is a directory under status/.
		if message.ValidID(id) != nil {
			return nil, refuse("has a request under %q, which is not a message id", id)
		}
		if !identity.ValidFingerprint(e.From) {
			return nil, refuse("names %q as the sender of %s, which is not a fingerprint", e.From, id)
		}
		switch e.Outcome {
		case "", statusAnswered, statusSuperseded, statusOverBudget, statusFailed:
		default:
			return nil, refuse("says %s ended %q, which is not how a request ends", id, e.Outcome)
		}
		if e.Reply != "" && message.ValidID(e.Reply) != nil {
			return nil, refuse("names the reply to %s as %q, which is not a message id", id, e.Reply)
		}
		if (e.Outcome == statusAnswered) != (e.Reply != "") {
			return nil, refuse("has %s ended %q with reply %q; an answered request has a reply and no other has", id, e.Outcome, e.Reply)
		}
		if e.Failures < 0 {
			return nil, refuse("has failures %d for %s, which is not a count", e.Failures, id)
		}
	}
	return rec, nil
}

// due says an answer's next send may go now: one never tried, or one
// whose last failed send is behind its backoff.
func (e *handleStatusEntry) due(now time.Time) bool {
	return e.Failures == 0 || !e.Tried.Add(retryBackoff(e.Failures)).After(now)
}

// save writes the record as the ledger is written.
func (rec *handleStatusRecord) save() error { return saveThrough(rec.path, rec) }

// spentAt is when a request cost the host a send, zero for one that cost
// none: when its answer went or was given up, or, for one whose answer was
// tried and did not go, its last try, whatever became of the request
// after. A request superseded or over budget with nothing tried cost
// nothing.
func (e *handleStatusEntry) spentAt() time.Time {
	switch {
	case e.Outcome == statusAnswered:
		return e.At
	case e.Failures > 0:
		return e.Tried
	}
	return time.Time{}
}

// spentSince is how many of a sender's requests have cost the host a send
// since a time: the ones answered, and the ones whose answer was tried
// and did not go, so that a sender who makes every send to them fail is
// held to the same count as one who is answered.
func (rec *handleStatusRecord) spentSince(from string, since time.Time) int {
	n := 0
	for _, e := range rec.Requests {
		if e.From == from && e.spentAt().After(since) {
			n++
		}
	}
	return n
}

// statusRequest is the request a message is, or nil for a message that is
// not one handle answers: a note, on the default channel, delivered whole,
// with ids of the shape a record's are and a status-request section that
// passes its rule. The rule is run again here, whatever Open held the
// message to, since a record in the inbox may have been saved by a release
// that kept a section of this name unread.
func statusRequest(m *store.Stored) *jobstatus.Request {
	if m.Inner.Body.Type != message.TypeNote || channelOf(m) != channels.Default || m.Newer != "" {
		return nil
	}
	if message.ValidID(m.Inner.ID) != nil || !identity.ValidFingerprint(m.Inner.From) {
		return nil
	}
	req, err := jobstatus.CheckRequestSections(m.Inner.Sections, m.Inner.Body)
	if err != nil {
		return nil
	}
	return req
}

// statusFor is the answer to a request from a sender: the sender's own
// jobs, newest admission first. With no ids it is the most recent MaxJobs
// and how many more there are. With ids it is those, in the order asked,
// each one that is no job of the sender's as unknown, whether it is
// another's or nobody's.
func (r *handleRun) statusFor(from string, req *jobstatus.Request) jobstatus.Answer {
	ans := jobstatus.Answer{Jobs: []jobstatus.Job{}}
	if len(req.IDs) > 0 {
		for _, id := range req.IDs {
			job := r.led.Jobs[id]
			if job == nil || job.From != from {
				ans.Jobs = append(ans.Jobs, jobstatus.Job{ID: id, State: jobstatus.StateUnknown})
				continue
			}
			ans.Jobs = append(ans.Jobs, statusOf(id, job))
		}
		return ans
	}
	ids := r.led.bySeq()
	slices.Reverse(ids)
	for _, id := range ids {
		job := r.led.Jobs[id]
		if job.From != from {
			continue
		}
		if len(ans.Jobs) == jobstatus.MaxJobs {
			if ans.More < jobstatus.MaxMore {
				ans.More++
			}
			continue
		}
		ans.Jobs = append(ans.Jobs, statusOf(id, job))
	}
	return ans
}

// statusOf is one job as its asker is told of it: what the ledger has, and
// nothing of the route's name, the queue or the reason. An attempt over
// the section's range, which no job reaches, is said at the range's end,
// and who skipped a job is said of a skipped job alone, whatever the
// ledger kept of a job that was skipped and then removed.
func statusOf(id string, job *handleJob) jobstatus.Job {
	by := ""
	if job.State == jobSkipped {
		by = job.By
		if by != jobstatus.ByOperator {
			by = jobstatus.ByFirstStart
		}
	}
	return jobstatus.Job{
		ID: id, Thread: job.Thread, Channel: job.Channel, State: job.State,
		Review: job.State == jobFailed && job.Review, By: by,
		Attempt: min(job.Attempt, jobstatus.MaxAttempt),
		Arrived: job.Arrived, Started: job.Started, Ended: job.Ended, Reply: job.Reply,
	}
}

// statusKept is where a request's answer is kept until it is recorded.
func (r *handleRun) statusKept(id string) (string, error) {
	// Held again at the join, whatever held it before.
	if message.ValidID(id) != nil {
		return "", fmt.Errorf("a status request's id %q is not a message id", id)
	}
	return filepath.Join(r.root, handleStatusDir, id), nil
}

// statusPass answers the status requests in a listing of the inbox. It
// runs under the run's lock where jobs run at once, since it reads the
// ledger. A fault of the host's, the record that cannot be written or keys
// that locked, is the error; a request's own trouble is written down
// against the request.
func (r *handleRun) statusPass(msgs []*store.Stored) error {
	if !r.cfg.answersStatus() {
		return nil
	}
	now := handleNow()
	// The requests with no outcome, by sender, in the inbox's order, so
	// that the last of each sender's is its newest. One its sender
	// withdrew is not answered, and is settled with the superseded.
	waiting := map[string][]*store.Stored{}
	var senders []string
	var passed []*store.Stored
	for _, m := range msgs {
		if statusRequest(m) == nil {
			continue
		}
		if e := r.status.Requests[m.Inner.ID]; e != nil && e.Outcome != "" {
			// Settled by a run that stopped before it could tidy up.
			if !m.Read {
				if err := r.statusTidy(m); err != nil {
					return err
				}
			}
			continue
		}
		if !m.Withdrawn.IsZero() {
			passed = append(passed, m)
			continue
		}
		if waiting[m.Inner.From] == nil {
			senders = append(senders, m.Inner.From)
		}
		waiting[m.Inner.From] = append(waiting[m.Inner.From], m)
	}
	var newest []*store.Stored
	for _, from := range senders {
		list := waiting[from]
		passed = append(passed, list[:len(list)-1]...)
		newest = append(newest, list[len(list)-1])
	}
	// Every request passed over is written down in one save of the
	// record, however many a sender had waiting, and tidied after it.
	if len(passed) > 0 {
		for _, m := range passed {
			r.statusEnd(m, statusSuperseded, "")
		}
		if err := r.status.save(); err != nil {
			return err
		}
		for _, m := range passed {
			if err := r.statusTidy(m); err != nil {
				return err
			}
		}
	}
	for _, m := range newest {
		from := m.Inner.From
		if e := r.status.Requests[m.Inner.ID]; e != nil && !e.due(now) {
			continue
		}
		// The count is of the sender's other requests: this one's own
		// earlier tries are its retries, held by their own bound.
		spent := r.status.spentSince(from, now.Add(-time.Hour))
		if e := r.status.Requests[m.Inner.ID]; e != nil && e.spentAt().After(now.Add(-time.Hour)) {
			spent--
		}
		if spent >= handleStatusPerHour {
			r.sayOnce("status "+from, "%s: status requests from %s are over %d an hour; left unanswered",
				prog, orNone(identity.Printable(m.SenderName)), handleStatusPerHour)
			if err := r.statusSettle(m, statusOverBudget, ""); err != nil {
				return err
			}
			continue
		}
		if err := r.statusAnswer(m); err != nil {
			return err
		}
	}
	return nil
}

// statusEnd writes a request's end into the record, unsaved. A request
// whose answer was tried keeps its failures and its last try, which are
// what its sender's hour counts.
func (r *handleRun) statusEnd(m *store.Stored, outcome, reply string) {
	e := r.status.Requests[m.Inner.ID]
	if e == nil {
		e = &handleStatusEntry{From: m.Inner.From}
		r.status.Requests[m.Inner.ID] = e
	}
	e.Outcome, e.Reply, e.At = outcome, reply, handleNow()
}

// statusTidy marks a settled request read and takes away what was kept
// for its answer. It follows the record's save, so a run that stops
// between the two leaves a request the next pass tidies and never one it
// answers again.
func (r *handleRun) statusTidy(m *store.Stored) error {
	// A request its owner took out of the inbox since the pass listed it
	// has nothing to mark, and is no fault of the host's.
	if now, err := r.s.Holding(store.Inbox, m.Inner.ID); err != nil {
		return err
	} else if now != nil {
		if err := r.s.MarkRead(store.Inbox, m.Inner.ID); err != nil {
			return err
		}
	}
	if kept, err := r.statusKept(m.Inner.ID); err == nil {
		os.RemoveAll(kept)
	}
	return nil
}

// statusSettle writes a request down as ended, saves the record, and
// tidies the request away.
func (r *handleRun) statusSettle(m *store.Stored, outcome, reply string) error {
	r.statusEnd(m, outcome, reply)
	if err := r.status.save(); err != nil {
		return err
	}
	return r.statusTidy(m)
}

// statusUnsent counts a send of a request's answer that did not get
// through, and ends the request as failed when its sends are spent.
func (r *handleRun) statusUnsent(m *store.Stored, why string) error {
	e := r.status.Requests[m.Inner.ID]
	if e == nil {
		e = &handleStatusEntry{From: m.Inner.From}
		r.status.Requests[m.Inner.ID] = e
	}
	e.Failures++
	e.Tried = handleNow()
	// A round in which an answer did not go is not a clean one.
	r.failed = true
	fmt.Fprintf(os.Stderr, "%s: the answer to the status request %s from %s did not go: %s\n",
		prog, shortID(m.Inner.ID), orNone(identity.Printable(m.SenderName)), identity.PrintableText(why))
	if e.Failures >= defaultRetries {
		return r.statusSettle(m, statusFailed, "")
	}
	return r.status.save()
}

// statusAnswer sends one request its answer: a reply on the request's
// thread, to its verified sender, by the relay it came through, on the
// channel it named for its answers (sendAnswer), sealed once and kept
// until it is recorded, so that a send tried again posts the same
// envelope. The list is the ledger's as it stands at the first seal: an
// attempt after it posts those words again and never a newer list, which
// would be a second answer under another id.
func (r *handleRun) statusAnswer(m *store.Stored) error {
	id := m.Inner.ID
	req := statusRequest(m)
	if req == nil {
		return nil
	}
	recipient, err := r.s.Resolve(m.Inner.From)
	if err != nil {
		// Its sender is no peer any more: nobody is told anything.
		return r.statusSettle(m, statusFailed, "")
	}
	relay, err := relayOf(r.s, m, "")
	if err != nil {
		return r.statusUnsent(m, err.Error())
	}
	kept, err := r.statusKept(id)
	if err != nil {
		return err
	}
	if err := r.makeDirs(kept); err != nil {
		return err
	}
	sealed := filepath.Join(kept, "sealed.json")
	ans := r.statusFor(m.Inner.From, req)
	text := ans.Text()
	var extra []wire.Section
	if k, err := readKeptSeal(sealed); err == nil && k != nil && k.Inner != nil && k.Inner.Body.InReplyTo == id {
		// The words of the envelope already sealed for this request, and
		// the section sealed with them, held to its rule again: the two
		// say one list, and a seal made afresh for default carries both.
		for _, s := range k.Inner.Sections {
			if s.Name == jobstatus.AnswerName {
				if _, err := jobstatus.CheckAnswer(s.Data); err == nil {
					text, extra = k.Inner.Body.Text, []wire.Section{s}
				}
			}
		}
	}
	if extra == nil {
		sec, err := jobstatus.AnswerSection(ans)
		if err != nil {
			// A ledger whose job the section's rule will not say: the
			// request's trouble and not the run's, said and settled, so
			// that one odd entry does not end the service at every round.
			fmt.Fprintf(os.Stderr, "%s: the status request %s from %s cannot be answered: %s\n",
				prog, shortID(id), orNone(identity.Printable(m.SenderName)), identity.PrintableText(err.Error()))
			return r.statusSettle(m, statusFailed, "")
		}
		extra = []wire.Section{sec}
	}
	body := message.Body{
		Type:      message.TypeReply,
		Subject:   m.Inner.Body.Subject,
		Thread:    m.Inner.Body.Thread,
		InReplyTo: id,
		Text:      text,
	}
	out, _, _, err := sendAnswer(r.s, r.id, relay, recipient, body, nil,
		sendMode{inline: true, sealed: sealed, posted: filepath.Join(kept, "posted.json"), extra: extra},
		replyChannelOf(m), func(text, sentence string) string {
			if strings.HasSuffix(text, "\n"+sentence) {
				return text
			}
			return text + "\n" + sentence
		})
	if err != nil {
		if isLocked(err) {
			return err
		}
		if isReceiveOnly(err) {
			return needsSendErr("auu handle run")
		}
		return r.statusUnsent(m, err.Error())
	}
	if !r.asJSON {
		fmt.Printf("status: answered %s from %s (reply %s)\n", shortID(id), orNone(identity.Printable(m.SenderName)), shortID(out.ID))
	}
	return r.statusSettle(m, statusAnswered, out.ID)
}

// statusDue is when the earliest answer whose send failed is due again,
// zero when none is.
func (r *handleRun) statusDue() time.Time {
	var at time.Time
	if r.status == nil {
		return at
	}
	for _, e := range r.status.Requests {
		if e.Outcome != "" || e.Failures == 0 {
			continue
		}
		if due := e.Tried.Add(retryBackoff(e.Failures)); at.IsZero() || due.Before(at) {
			at = due
		}
	}
	return at
}
