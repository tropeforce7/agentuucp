package jobstatus_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tropeforce7/agentuucp/internal/jobstatus"
	"github.com/tropeforce7/agentuucp/internal/message"
	"github.com/tropeforce7/agentuucp/internal/wire"
)

// idN is a message id that differs for each n.
func idN(n int) string { return fmt.Sprintf("%032x", n+1) }

func ids(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = idN(i)
	}
	return out
}

var when = time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

// aJob is a job that passes the rule, for a test to change one thing of.
func aJob(n int) jobstatus.Job {
	return jobstatus.Job{ID: idN(n), Thread: idN(n + 1000), Channel: "documents", State: jobstatus.StateSucceeded,
		Attempt: 1, Arrived: when, Started: when, Ended: when, Reply: idN(n + 2000)}
}

func dataOf(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A request's rule, in its order: the size before the decode, the strict
// decode, then the ids: at most fifty, each a message id, none twice.
func TestAStatusRequestIsHeldToItsRule(t *testing.T) {
	for name, data := range map[string]string{
		"no ids":      `{"ids":[]}`,
		"null":        `{"ids":null}`,
		"no key":      `{}`,
		"one id":      `{"ids":["` + idN(0) + `"]}`,
		"fifty ids":   string(dataOf(t, jobstatus.Request{IDs: ids(jobstatus.MaxIDs)})),
		"at the size": `{"ids":[]}` + strings.Repeat(" ", jobstatus.MaxRequestBytes-len(`{"ids":[]}`)),
	} {
		if _, err := jobstatus.CheckRequest([]byte(data)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, c := range []struct{ name, data, want string }{
		{"one byte over the size", `{"ids":[]}` + strings.Repeat(" ", jobstatus.MaxRequestBytes+1-len(`{"ids":[]}`)), "over the 4096 it may be"},
		{"over the size and not JSON", strings.Repeat("x", jobstatus.MaxRequestBytes+1), "over the 4096 it may be"},
		{"fifty-one ids", string(dataOf(t, jobstatus.Request{IDs: ids(jobstatus.MaxIDs + 1)})), "51 ids, at most 50"},
		{"an id one short", `{"ids":["` + idN(0)[:31] + `"]}`, "not a message id"},
		{"an id one long", `{"ids":["` + idN(0) + `0"]}`, "not a message id"},
		{"an id in uppercase", `{"ids":["` + strings.Repeat("A", 32) + `"]}`, "not a message id"},
		{"an id that is a path", `{"ids":["../../../../../../../../etc/passwd"]}`, "not a message id"},
		{"an empty id", `{"ids":[""]}`, "not a message id"},
		{"an id twice", `{"ids":["` + idN(0) + `","` + idN(0) + `"]}`, "an id named twice"},
		{"a field it does not have", `{"ids":[],"all":true}`, `unknown field "all"`},
		{"the key in another case", `{"IDs":[]}`, "IDs"},
		{"not an object", `[]`, "cannot unmarshal array"},
		{"ids not a list", `{"ids":"all"}`, "cannot unmarshal string"},
		{"an id that is a number", `{"ids":[7]}`, "cannot unmarshal number"},
		{"trailing data", `{"ids":[]} x`, "trailing"},
	} {
		_, err := jobstatus.CheckRequest([]byte(c.data))
		if !errors.Is(err, jobstatus.ErrForm) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want the form's refusal saying %q", c.name, err, c.want)
		}
	}
}

// The request's cap is above the largest a writer makes, compactly and
// indented, and the comment's figure is the encoder's.
func TestMaxRequestBytesHoldsTheLargestRequest(t *testing.T) {
	sec, err := jobstatus.RequestSection(ids(jobstatus.MaxIDs))
	if err != nil {
		t.Fatal(err)
	}
	if len(sec.Data) != 1759 {
		t.Errorf("the largest request is %d bytes compactly; the constant's comment says 1759", len(sec.Data))
	}
	indented, _ := json.MarshalIndent(jobstatus.Request{IDs: ids(jobstatus.MaxIDs)}, "", "  ")
	if _, err := jobstatus.CheckRequest(indented); err != nil {
		t.Errorf("the largest request indented, %d bytes: %v", len(indented), err)
	}
	if empty, err := jobstatus.RequestSection(nil); err != nil || string(empty.Data) != `{"ids":[]}` || empty.Critical {
		t.Errorf("a request for the most recent: %s, %v", empty.Data, err)
	}
	if _, err := jobstatus.RequestSection(ids(jobstatus.MaxIDs + 1)); !errors.Is(err, jobstatus.ErrForm) {
		t.Errorf("a section for fifty-one ids: %v", err)
	}
}

// A request is held to the message it is on: never critical, on a note
// that answers nothing and carries no attachment.
func TestAStatusRequestIsHeldToItsMessage(t *testing.T) {
	sec, _ := jobstatus.RequestSection(nil)
	note := jobstatus.RequestBody(idN(0))
	if req, err := jobstatus.CheckRequestSections([]wire.Section{sec}, note); err != nil || req == nil {
		t.Fatalf("a request on its own note: %v, %v", req, err)
	}
	if req, err := jobstatus.CheckRequestSections(nil, note); err != nil || req != nil {
		t.Fatalf("a note with no section: %v, %v", req, err)
	}
	critical := sec
	critical.Critical = true
	ask, reply, inReply, withFile := note, note, note, note
	ask.Type = message.TypeAsk
	reply.Type, reply.InReplyTo = message.TypeReply, idN(1)
	inReply.InReplyTo = idN(1)
	withFile.Attachments = []message.Attachment{{Name: "a.txt"}}
	for _, c := range []struct {
		name string
		sec  wire.Section
		body message.Body
		want string
	}{
		{"critical", critical, note, "marked critical"},
		{"on an ask", sec, ask, "only a note carries one"},
		{"on a reply", sec, reply, "only a note carries one"},
		{"on a note that answers a message", sec, inReply, "answers another message"},
		{"with an attachment", sec, withFile, "carries an attachment"},
		{"data that breaks the rule", wire.Section{Name: jobstatus.RequestName, Data: json.RawMessage(`{"ids":["x"]}`)}, note, "not a message id"},
	} {
		req, err := jobstatus.CheckRequestSections([]wire.Section{c.sec}, c.body)
		if req != nil || !errors.Is(err, jobstatus.ErrForm) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, %v; want the form's refusal saying %q", c.name, req, err, c.want)
		}
	}
}

// An answer's rule, in its order: the size, the strict decode, at most
// fifty jobs, each job by its own rule, no job twice, and the count left
// out within its range.
func TestAStatusAnswerIsHeldToItsRule(t *testing.T) {
	fifty := jobstatus.Answer{}
	for i := 0; i < jobstatus.MaxJobs; i++ {
		fifty.Jobs = append(fifty.Jobs, aJob(i))
	}
	unknown := jobstatus.Job{ID: idN(0), State: jobstatus.StateUnknown}
	skipped := aJob(0)
	skipped.State, skipped.By = jobstatus.StateSkipped, jobstatus.ByOperator
	review := aJob(0)
	review.State, review.Review = jobstatus.StateFailed, true
	queued := jobstatus.Job{ID: idN(0), Thread: idN(1), Channel: "documents", State: jobstatus.StateQueued, Arrived: when}
	atAttempt := aJob(0)
	atAttempt.Attempt = jobstatus.MaxAttempt
	for name, ans := range map[string]jobstatus.Answer{
		"no jobs":                 {Jobs: []jobstatus.Job{}},
		"one job":                 {Jobs: []jobstatus.Job{aJob(0)}},
		"fifty jobs":              fifty,
		"unknown":                 {Jobs: []jobstatus.Job{unknown}},
		"skipped by the operator": {Jobs: []jobstatus.Job{skipped}},
		"failed and in review":    {Jobs: []jobstatus.Job{review}},
		"queued, never run":       {Jobs: []jobstatus.Job{queued}},
		"at the attempt's cap":    {Jobs: []jobstatus.Job{atAttempt}},
		"more at its cap":         {Jobs: []jobstatus.Job{}, More: jobstatus.MaxMore},
	} {
		if _, err := jobstatus.CheckAnswer(dataOf(t, ans)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	change := func(f func(*jobstatus.Job)) string {
		j := aJob(0)
		f(&j)
		return string(dataOf(t, jobstatus.Answer{Jobs: []jobstatus.Job{j}}))
	}
	fiftyOne := fifty
	fiftyOne.Jobs = append(append([]jobstatus.Job{}, fifty.Jobs...), aJob(jobstatus.MaxJobs))
	for _, c := range []struct{ name, data, want string }{
		{"over the size and not JSON", strings.Repeat("x", jobstatus.MaxAnswerBytes+1), "over the 98304 it may be"},
		{"one byte over the size", `{"jobs":[],"more":0}` + strings.Repeat(" ", jobstatus.MaxAnswerBytes+1-len(`{"jobs":[],"more":0}`)), "over the 98304 it may be"},
		{"fifty-one jobs", string(dataOf(t, fiftyOne)), "51 jobs, at most 50"},
		{"a job twice", string(dataOf(t, jobstatus.Answer{Jobs: []jobstatus.Job{aJob(0), aJob(0)}})), "a job twice"},
		{"an id that is a path", change(func(j *jobstatus.Job) { j.ID = "../../etc/passwd" }), "id is not a message id"},
		{"an id one short", change(func(j *jobstatus.Job) { j.ID = j.ID[:31] }), "id is not a message id"},
		{"a state nobody is in", change(func(j *jobstatus.Job) { j.State = "exploded" }), "a state that is not a job's"},
		{"a state in another case", change(func(j *jobstatus.Job) { j.State = "Succeeded" }), "a state that is not a job's"},
		{"no state", change(func(j *jobstatus.Job) { j.State = "" }), "a state that is not a job's"},
		{"unknown that says a thread", change(func(j *jobstatus.Job) { j.State = jobstatus.StateUnknown }), "says more than its id"},
		{"a thread with an ESC", change(func(j *jobstatus.Job) { j.Thread = "\x1b[2J" }), "thread is not a message id"},
		{"a channel that is a path", change(func(j *jobstatus.Job) { j.Channel = "a/b" }), "channel is not a channel's name"},
		{"a channel with an ESC", change(func(j *jobstatus.Job) { j.Channel = "a\x1bb" }), "channel is not a channel's name"},
		{"a channel one byte over", change(func(j *jobstatus.Job) { j.Channel = strings.Repeat("a", 65) }), "channel is not a channel's name"},
		{"no channel", change(func(j *jobstatus.Job) { j.Channel = "" }), "channel is not a channel's name"},
		{"in review and succeeded", change(func(j *jobstatus.Job) { j.Review = true }), "in review that has not failed"},
		{"skipped by somebody else", change(func(j *jobstatus.Job) { j.State, j.By = jobstatus.StateSkipped, "mallory" }), "skipped by nobody"},
		{"a skipper on a job not skipped", change(func(j *jobstatus.Job) { j.By = jobstatus.ByOperator }), "skipper and state disagree"},
		{"skipped by nobody", change(func(j *jobstatus.Job) { j.State = jobstatus.StateSkipped }), "skipper and state disagree"},
		{"attempt -1", change(func(j *jobstatus.Job) { j.Attempt = -1 }), "outside 0 to 1048576"},
		{"attempt one over", change(func(j *jobstatus.Job) { j.Attempt = jobstatus.MaxAttempt + 1 }), "outside 0 to 1048576"},
		{"attempt at the type's minimum", `{"jobs":[{"id":"` + idN(0) + `","thread":"` + idN(1) + `","channel":"c","state":"queued","review":false,"by":"","attempt":-9223372036854775808,"arrived":"0001-01-01T00:00:00Z","started":"0001-01-01T00:00:00Z","ended":"0001-01-01T00:00:00Z","reply":""}],"more":0}`, "outside 0 to 1048576"},
		{"attempt past the type", `{"jobs":[{"id":"` + idN(0) + `","thread":"` + idN(1) + `","channel":"c","state":"queued","review":false,"by":"","attempt":9223372036854775808,"arrived":"0001-01-01T00:00:00Z","started":"0001-01-01T00:00:00Z","ended":"0001-01-01T00:00:00Z","reply":""}],"more":0}`, "cannot unmarshal number"},
		{"attempt as a fraction", `{"jobs":[{"id":"` + idN(0) + `","state":"unknown","attempt":1.5}],"more":0}`, "cannot unmarshal number"},
		{"a reply that is not an id", change(func(j *jobstatus.Job) { j.Reply = "yes" }), "reply is not a message id"},
		{"a time that is not one", `{"jobs":[{"id":"` + idN(0) + `","state":"unknown","arrived":"yesterday"}],"more":0}`, "parsing time"},
		{"more -1", `{"jobs":[],"more":-1}`, "outside 0 to 1073741824"},
		{"more one over", fmt.Sprintf(`{"jobs":[],"more":%d}`, jobstatus.MaxMore+1), "outside 0 to 1073741824"},
		{"more past the type", `{"jobs":[],"more":9223372036854775808}`, "cannot unmarshal number"},
		{"a field it does not have", `{"jobs":[],"more":0,"route":"import"}`, `unknown field "route"`},
		{"a job field it does not have", `{"jobs":[{"id":"` + idN(0) + `","state":"unknown","route":"import"}],"more":0}`, `unknown field "route"`},
		{"not an object", `[]`, "cannot unmarshal array"},
	} {
		_, err := jobstatus.CheckAnswer([]byte(c.data))
		if !errors.Is(err, jobstatus.ErrForm) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want the form's refusal saying %q", c.name, err, c.want)
		}
	}
}

// The answer's cap is above the largest a writer makes: fifty jobs each
// at its largest, a channel of 64 bytes written as six each, compactly
// and indented, and the comment's figure for one job is the encoder's.
func TestMaxAnswerBytesHoldsTheLargestAnswer(t *testing.T) {
	largest := func(n int) jobstatus.Job {
		j := aJob(n)
		j.Channel = strings.Repeat("&", 64)
		j.State, j.By, j.Attempt, j.Reply = jobstatus.StateSkipped, jobstatus.ByFirstStart, jobstatus.MaxAttempt, idN(n+2000)
		far := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
		j.Arrived, j.Started, j.Ended = far, far, far
		return j
	}
	if one := len(dataOf(t, largest(0))); one != 722 {
		t.Errorf("a job at its largest is %d bytes compactly; the constant's comment says 722", one)
	}
	ans := jobstatus.Answer{More: jobstatus.MaxMore}
	for i := 0; i < jobstatus.MaxJobs; i++ {
		ans.Jobs = append(ans.Jobs, largest(i))
	}
	sec, err := jobstatus.AnswerSection(ans)
	if err != nil {
		t.Fatal(err)
	}
	indented, _ := json.MarshalIndent(ans, "", "  ")
	if len(sec.Data) > jobstatus.MaxAnswerBytes || len(indented) > jobstatus.MaxAnswerBytes {
		t.Fatalf("the largest answer is %d bytes compactly and %d indented, over the cap of %d", len(sec.Data), len(indented), jobstatus.MaxAnswerBytes)
	}
	if _, err := jobstatus.CheckAnswer(indented); err != nil {
		t.Errorf("the largest answer indented: %v", err)
	}
	if empty, err := jobstatus.AnswerSection(jobstatus.Answer{}); err != nil || string(empty.Data) != `{"jobs":[],"more":0}` || empty.Critical {
		t.Errorf("an answer of no jobs: %s, %v", empty.Data, err)
	}
}

// An answer is held to the message it is on: never critical, on a reply
// to a message, with no attachment.
func TestAStatusAnswerIsHeldToItsMessage(t *testing.T) {
	sec, _ := jobstatus.AnswerSection(jobstatus.Answer{Jobs: []jobstatus.Job{aJob(0)}})
	reply := message.Body{Type: message.TypeReply, Thread: idN(0), InReplyTo: idN(1), Text: "x"}
	if ans, err := jobstatus.CheckAnswerSections([]wire.Section{sec}, reply); err != nil || ans == nil || len(ans.Jobs) != 1 {
		t.Fatalf("an answer on a reply: %v, %v", ans, err)
	}
	if ans, err := jobstatus.CheckAnswerSections(nil, reply); err != nil || ans != nil {
		t.Fatalf("a reply with no section: %v, %v", ans, err)
	}
	critical := sec
	critical.Critical = true
	note, opening, withFile := reply, reply, reply
	note.Type = message.TypeNote
	opening.InReplyTo = ""
	withFile.Attachments = []message.Attachment{{Name: "a.txt"}}
	for _, c := range []struct {
		name string
		sec  wire.Section
		body message.Body
		want string
	}{
		{"critical", critical, reply, "marked critical"},
		{"on a note", sec, note, "not on a reply to a message"},
		{"on a reply that answers nothing", sec, opening, "not on a reply to a message"},
		{"with an attachment", sec, withFile, "carries an attachment"},
		{"data that breaks the rule", wire.Section{Name: jobstatus.AnswerName, Data: json.RawMessage(`{"jobs":[{"id":"x"}]}`)}, reply, "not a message id"},
	} {
		ans, err := jobstatus.CheckAnswerSections([]wire.Section{c.sec}, c.body)
		if ans != nil || !errors.Is(err, jobstatus.ErrForm) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, %v; want the form's refusal saying %q", c.name, ans, err, c.want)
		}
	}
}

// The text of an answer says each job in a line, for a reader without the
// section, and says nothing but an id of an unknown one.
func TestAnAnswersTextSaysEachJob(t *testing.T) {
	done := aJob(0)
	review := aJob(1)
	review.State, review.Review, review.Reply = jobstatus.StateFailed, true, ""
	skipped := jobstatus.Job{ID: idN(2), Thread: idN(3), Channel: "bug reports", State: jobstatus.StateSkipped, By: jobstatus.ByFirstStart, Arrived: when}
	unknown := jobstatus.Job{ID: idN(4), State: jobstatus.StateUnknown}
	got := jobstatus.Answer{Jobs: []jobstatus.Job{done, review, skipped, unknown}, More: 3}.Text()
	want := "handle: 4 jobs\n" +
		idN(0) + ` succeeded on "documents" attempt 1 arrived 2026-12-20T09:00:00Z started 2026-12-20T09:00:00Z ended 2026-12-20T09:00:00Z reply ` + idN(2000) + "\n" +
		idN(1) + ` failed (in review) on "documents" attempt 1 arrived 2026-12-20T09:00:00Z started 2026-12-20T09:00:00Z ended 2026-12-20T09:00:00Z` + "\n" +
		idN(2) + ` skipped (by first-start) on "bug reports" arrived 2026-12-20T09:00:00Z` + "\n" +
		idN(4) + " unknown\n" +
		"and 3 more, older; name a job's message id to ask about it"
	if got != want {
		t.Errorf("the text:\n%s\nwant:\n%s", got, want)
	}
	if err := message.ValidText(got); err != nil {
		t.Errorf("the text does not pass a message's text rule: %v", err)
	}
	if got := (jobstatus.Answer{}).Text(); got != "handle: no jobs" {
		t.Errorf("no jobs: %q", got)
	}
	if got := (jobstatus.Answer{Jobs: []jobstatus.Job{unknown}}).Text(); got != "handle: 1 job\n"+idN(4)+" unknown" {
		t.Errorf("one job: %q", got)
	}
}

// Both sections are known on a message and nowhere else.
func TestTheStatusSectionsAreKnownOnAMessageAlone(t *testing.T) {
	for _, name := range []string{jobstatus.RequestName, jobstatus.AnswerName} {
		if !wire.Known(name, wire.OnMessage) || wire.Known(name, wire.OnManifest) ||
			wire.Known(name, wire.OnRequest) || wire.Known(name, wire.OnAnswer) {
			t.Errorf("%s is not known on a message alone", name)
		}
	}
}

// TestLimitStatusAnswerNumbers: an answer's two counts are held to their
// ranges, a job's attempt to 0 through MaxAttempt and the jobs left out
// to 0 through MaxMore, at each edge, one step past it and the type's
// extremes.
func TestLimitStatusAnswerNumbers(t *testing.T) {
	job := func(attempt string) string {
		return `{"jobs":[{"id":"` + idN(0) + `","thread":"` + idN(1) + `","channel":"c","state":"queued","review":false,"by":"","attempt":` + attempt +
			`,"arrived":"0001-01-01T00:00:00Z","started":"0001-01-01T00:00:00Z","ended":"0001-01-01T00:00:00Z","reply":""}],"more":0}`
	}
	more := func(n string) string { return `{"jobs":[],"more":` + n + `}` }
	for _, c := range []struct {
		data string
		good bool
	}{
		{job("0"), true}, {job("1"), true}, {job(fmt.Sprint(jobstatus.MaxAttempt)), true},
		{job("-1"), false}, {job(fmt.Sprint(jobstatus.MaxAttempt + 1)), false},
		{job("9223372036854775807"), false}, {job("-9223372036854775808"), false}, {job("9223372036854775808"), false},
		{more("0"), true}, {more("1"), true}, {more(fmt.Sprint(jobstatus.MaxMore)), true},
		{more("-1"), false}, {more(fmt.Sprint(jobstatus.MaxMore + 1)), false},
		{more("9223372036854775807"), false}, {more("-9223372036854775808"), false}, {more("9223372036854775808"), false},
	} {
		if _, err := jobstatus.CheckAnswer([]byte(c.data)); c.good != (err == nil) {
			t.Errorf("%s: %v; want good %v", c.data, err, c.good)
		}
	}
}
