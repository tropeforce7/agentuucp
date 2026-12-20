package auu

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tropeforce7/agentuucp/internal/identity"
	"github.com/tropeforce7/agentuucp/internal/jobstatus"
	"github.com/tropeforce7/agentuucp/internal/store"
	"github.com/tropeforce7/agentuucp/internal/wire"
)

// auu jobs: ask a host that runs auu handle for the state of the jobs this
// identity launched there.
//
// The request is a note to the host's default channel carrying the
// status-request section, and the answer a reply on its thread carrying
// the status-answer section (internal/jobstatus). The command sends the
// one and waits for the other. An answer is only ever one that the host
// asked sent, in reply to this request, whose section passes its rule: a
// reply from anybody else on the thread, or one without the section, is
// left in the inbox for the person to read.

// jobsJSON is 'auu jobs --json'.
type jobsJSON struct {
	// Request and Thread are the request sent, and To the host asked.
	Request string `json:"request"`
	Thread  string `json:"thread"`
	To      string `json:"to"`
	ToName  string `json:"to_name"`
	// Answered says an answer came in time, and Reply is its id.
	Answered bool   `json:"answered"`
	Reply    string `json:"reply,omitempty"`
	// Jobs is the host's list and More how many of this identity's jobs
	// it left out, both as the answer gave them.
	Jobs []jobstatus.Job `json:"jobs"`
	More int             `json:"more"`
}

func cmdJobs(args []string) error {
	fs := newFlagSet("jobs")
	to := fs.String("to", "", "the host to ask: a peer's name or fingerprint")
	timeout := fs.Duration("timeout", 2*time.Minute, "give up waiting for the answer after this long")
	interval := fs.Duration("interval", 20*time.Second, "how often to check the relay")
	noWait := fs.Bool("no-wait", false, "send the request and do not wait for the answer")
	asJSON := fs.Bool("json", false, "machine readable output")
	replyChannel := replyChannelFlag(fs)
	relay := relayFlag(fs)
	ids, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if *to == "" {
		return usageErrf("usage: %s jobs --to HOST [MESSAGE-ID]...", prog)
	}
	// Before anything is sealed: the ids are a message's, whole, as auu
	// send printed them, since the host reads them as it reads its ledger.
	if err := jobstatus.ValidIDs(ids); err != nil {
		return usageErrf("%v; name each job by the whole message id of the ask that launched it, at most %d", err, jobstatus.MaxIDs)
	}
	if *interval < 5*time.Second {
		return usageErrf("--interval must be at least 5s; polling harder does not make an answer arrive sooner")
	}
	if *timeout <= 0 {
		return usageErrf("--timeout must be more than nothing; a wait of %s is over before it starts", *timeout)
	}
	answerOn, err := replyChannelFor(*replyChannel)
	if err != nil {
		return err
	}
	// A host's answer goes to a mailbox on the relay the request came
	// through, as a job's reply does, and a request that crossed a relay
	// has none there: refused here, before a request is sent that nothing
	// could answer.
	if path, _ := store.SplitAddress(*to); len(path) > 0 {
		return usageErrf("--to %q goes by way of another relay, and a host cannot answer a status request across one yet; "+
			"ask a host on a relay you share", *to)
	}
	s, id, err := loadIdentity()
	if err != nil {
		return err
	}
	r, err := selectRelay(s, *relay)
	if err != nil {
		return err
	}
	host, err := s.Resolve(*to)
	if err != nil {
		return usageErrf("%v", err)
	}
	sec, err := jobstatus.RequestSection(ids)
	if err != nil {
		return usageErrf("%v", err)
	}
	sent, _, err := sendSealed(s, id, r, host, jobstatus.RequestBody(""), nil,
		sendMode{inline: true, replyChannel: answerOn, extra: []wire.Section{sec}})
	if err != nil {
		return err
	}
	out := jobsJSON{Request: sent.ID, Thread: sent.Thread, To: host.Fingerprint(), ToName: host.Name, Jobs: []jobstatus.Job{}}
	if *noWait {
		if *asJSON {
			return printJSON(out)
		}
		_, err := fmt.Printf("asked %s for the status of your jobs (request %s)\nRead the answer with: %s wait --thread %s\n",
			peerLabel(host), sent.ID, prog, sent.Thread)
		return err
	}
	relays, err := waitRelays(s, sent.Thread, *relay)
	if err != nil {
		return err
	}
	m, _, err := awaitOnThread(s, id, relays, sent.Thread, map[string]bool{}, *timeout, *interval,
		func(m *store.Stored) bool { return statusAnswerTo(m, sent.ID, host.Fingerprint()) != nil })
	if err != nil {
		return err
	}
	if m == nil {
		if *asJSON {
			if err := printJSON(out); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(os.Stderr, "no answer from %s after %s. A host answers status requests when it runs %s handle on v0.23.0 or later "+
				"with status on; if the answer comes later, read it with '%s inbox'\n", peerLabel(host), timeout.String(), prog, prog)
		}
		return &exitError{code: exitTimeout, err: fmt.Errorf("timed out waiting for the answer to status request %s", sent.ID)}
	}
	ans := statusAnswerTo(m, sent.ID, host.Fingerprint())
	out.Answered, out.Reply, out.Jobs, out.More = true, m.Inner.ID, ans.Jobs, ans.More
	if *asJSON {
		return printJSON(out)
	}
	// Every word of a line is this program's or passed the section's
	// rule, and each line is escaped for the terminal all the same.
	for _, line := range strings.Split(ans.Text(), "\n") {
		if _, err := fmt.Println(identity.PrintableText(line)); err != nil {
			return err
		}
	}
	return nil
}

// statusAnswerTo is the answer a message is to the request given, sent by
// the host asked, or nil: a reply to that request, whose verified sender is
// the host, carrying a status-answer section that passes its rule. The
// rule is run here, on the record as it was stored.
func statusAnswerTo(m *store.Stored, request, host string) *jobstatus.Answer {
	if m.Inner.From != host || m.Inner.Body.InReplyTo != request || m.Newer != "" {
		return nil
	}
	ans, err := jobstatus.CheckAnswerSections(m.Inner.Sections, m.Inner.Body)
	if err != nil {
		return nil
	}
	return ans
}
