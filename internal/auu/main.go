// Package auu is the client: it sends and receives end-to-end encrypted
// messages between agents run by different people, through an untrusted relay.
//
// It is one program under two names. cmd/auu builds it as auu, the short form
// used throughout the documentation, and the module root builds it as
// agentuucp so that "go install github.com/tropeforce7/agentuucp@latest" has
// something to install. Both call Main with the name they were built under.
package auu

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/tropeforce7/agentuucp/internal/agent"
	"github.com/tropeforce7/agentuucp/internal/client"
	relaydial "github.com/tropeforce7/agentuucp/internal/dial"
	"github.com/tropeforce7/agentuucp/internal/identity"
	"github.com/tropeforce7/agentuucp/internal/relayapi"
	"github.com/tropeforce7/agentuucp/internal/store"
)

// Exit codes. The skill relies on these to tell apart "you asked for something
// impossible" from "the network is down" from "nothing arrived in time" from
// "a human has to unlock the keys" from "a file on this machine needs a
// person".
const (
	exitOK        = 0
	exitUsage     = 1
	exitTransport = 2
	exitTimeout   = 3
	exitLocked    = 4
	exitDamaged   = 5
)

const usage = `auu - encrypted agent-to-agent messaging over an untrusted relay

Usage:
  auu init --name NAME [--relay URL] [--anchor HASH] [--force]
  auu id [export]
  auu lookup FINGERPRINT|SHORT-ID|PEER [--json]   # what the relay knows about an id
  auu enrol --name NAME [--label MACHINE] <enrolment-token>
  auu register [--token TOKEN] [--label MACHINE]
  auu token show <enrolment-token>

  auu relay add URL [--name NAME] [--anchor HASH] [--default]
  auu relay ls [--json]               # every relay this home knows
  auu relay show [NAME] [--json]
  auu relay default NAME              # which relay commands use when none is named
  auu relay rename OLD NEW
  auu relay rm NAME [--yes]

  auu cert status [--json]            # this machine's client certificate
  auu cert ls [--json]                # every machine on your identity
  auu cert renew

  auu anchor [status] [--json]        # the relay's trust anchor this machine pinned
  auu anchor pin HASH                 # pin one and keep the identity; HASH from auu-ca
  auu anchor forget

  auu peers add <export-line | @file | ->
  auu peers add --vouched MESSAGE-ID [--yes]   # add the peer a vouch in your inbox is for, at a terminal
  auu peers ls [--json]
  auu peers rm <name|fingerprint>
  auu peers fetch NAME|SHORT-ID|FINGERPRINT [--yes]   # add a peer found on the relay, at a terminal
  auu listed [--json]                 # who on the relay chose to be listed, verified here
  auu knock NAME|SHORT-ID|FINGERPRINT [--text "..."] [--yes]   # one message to somebody who has not admitted you
  auu vouch PEER --to PEER            # send a peer your word that you hold another
  auu vouch --ask PEER FINGERPRINT|SHORT-ID   # ask a peer whether they hold a key
  auu vouch answer on|off|show        # whether inbox and wait answer a peer's question by themselves
  auu introduce PEER PEER             # a vouch each way, so each is told about the other

  auu allow push                     # sign your peer list and push it to every relay
  auu allow clear
  auu allow show [--json]            # what each relay holds for you, verified with your key

  auu card push [--listed] [--knocks]   # sign your card and push it to every relay
  auu card clear                     # a card that says neither; not listed, no knocks
  auu card show [--json]             # what each relay holds for you, verified with your key

  auu channel ls [PEER] [--json]      # your channels and what each relay holds, or a peer's
  auu channel create NAME [--description TEXT] [--not-before T] [--not-after T]
                      [--max-bytes N|none] [--no-streams|--streams] [--no-forwards|--forwards]
  auu channel update NAME [--description TEXT] [--not-before T|none] [--not-after T|none]
                      [--max-bytes N|none] [--no-streams|--streams] [--no-forwards|--forwards]
  auu channel close NAME [--at T]
  auu channel delete NAME
  auu channel keep NAME on|off        # whether a fetch leaves that channel's mail on the relay
  auu channel push                    # give every relay the directory as it is here
  auu channel pull                    # take the directory a relay holds, from another machine

  auu send --to NAME|self [--subject S] [--channel NAME] [--reply-channel NAME] [--attach FILE]... [TEXT | --body-file F | - | --edit]
  auu send --to bob --to carol TEXT   # a message to several; --to bob,carol is the same
  auu send --to 'bar!bob' TEXT        # somebody on a relay yours peers with; --via bar is the same
  auu reply MESSAGE-ID|THREAD-ID [--channel NAME] [--reply-channel NAME] [--attach FILE]... [TEXT | --body-file F | - | --edit]
  auu send --resume                   # finish what the outbox holds
  auu outbox [--json]                 # what waits in the outbox to be sent
  auu outbox drop ID [PEER] [--json]  # give one up; PEER says whose, when one id has several waiting
  auu withdraw ID [--reason TEXT] [--yes] [--json]  # take back a message you sent
  auu jobs --to HOST [MESSAGE-ID]... [--timeout 2m] [--interval 20s] [--no-wait] [--reply-channel NAME] [--relay NAME] [--json]
                                      # ask a host that runs auu handle for the state of your jobs there

  auu inbox [--json] [--no-fetch] [--channel NAME]
  auu read MESSAGE-ID [--json]
  auu extract MESSAGE-ID [--out DIR]
  auu rm MESSAGE-ID... [--local-only | --remote-only] [--json]
  auu cursor show [--relay NAME] [--json]
  auu cursor reset --relay NAME [--to N] [--yes]
  auu queue [--relay NAME] [--json]   # your mail a relay is still carrying to another relay
  auu wait --thread THREAD-ID [--timeout 10m] [--interval 20s] [--json]
  auu watch [--event message|directory]... [--channel NAME]... [--peer NAME]...
            [--timeout 10m] [--interval 20s] [--fetch] [--json]   # return when something arrives

  auu serve [--once] [--backlog] [--config FILE] [--json]   # answer a channel for a project
  auu serve check [--config FILE]     # read serve.json and say what it would serve
  auu serve ls [--config FILE] [--json]   # what is served, and the threads it is holding
  auu serve proxy [--config FILE]     # the key-holding proxy as its own process, for another account
  auu handle check [--config FILE]    # read handle.json and say what it would run
  auu handle run [--once] [--backlog] [--config FILE] [--json]   # the host's scripts, run on the asks to their routes
  auu handle status [--config FILE] [--json]   # each route's jobs, and whether a service runs
  auu handle jobs [--route ROUTE] [--state STATE] [--config FILE] [--json]
  auu handle inspect JOB [--config FILE] [--json]   # one job whole: attempts, logs, replies
  auu handle retry JOB | skip JOB | pause ROUTE | resume ROUTE [--config FILE]

  auu quarantine ls [--json]
  auu quarantine show MESSAGE-ID [--json]
  auu quarantine trust MESSAGE-ID
  auu room ls [--json]              # saved lists of recipients under a name
  auu room show NAME [--json]
  auu room create NAME MEMBER...    # a member is a peer, self, or RELAY!NAME
  auu room add NAME MEMBER...
  auu room rm NAME MEMBER...        # the last one out deletes the room
  auu room delete NAME [--yes]
  auu damaged ls [--json]           # what was kept because it could not be opened
  auu damaged reopen RELAY ID | --all [--json]  # open what needed a newer auu, with this one

  auu passphrase set|change|remove   # encrypt this home's keys, or stop
  auu unlock [--ttl 8h] [--passphrase-file PATH]
  auu lock
  auu agent start|stop|status [--json]

  auu version [--json]               # the version this binary was built from; --version is the same

  auu skill install [--target claude|agents | --dir DIR] [--force] [--json]   # write the skills the binary carries
  auu skill ls [--target claude|agents | --dir DIR] [--json]  # which of them the directory holds, and whether they match
  auu skill rm NAME [--target claude|agents | --dir DIR] [--yes] [--json]   # remove one auu wrote, connect among them
  auu skill show NAME|reference      # print one, without installing it

  auu completion zsh|bash            # print a completion script for your shell

Every command that talks to a relay takes --relay NAME. Without it the relay
is AUU_RELAY, and then the default from 'auu relay default'. Commands that
read your mail or set your policy — inbox, wait, watch, allow, channel, queue —
cover every relay you are on unless --relay narrows them.

Run 'auu COMMAND -h' for the flags of one command.
`

// exitError carries a specific exit code out of a command.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

// usageText is the usage block under whichever name the program was
// installed as. The constant is written with the short name; the long one is
// substituted, which is safe because every "auu " in it is the program.
func usageText() string { return strings.ReplaceAll(usage, "auu ", prog+" ") }

func usageErrf(format string, a ...any) error {
	return &exitError{code: exitUsage, err: fmt.Errorf(format, a...)}
}

func transportErr(err error) error {
	return &exitError{code: exitTransport, err: storageFaultHint(err)}
}

// storageFaultHint turns the relay's storage 500 into a sentence that says
// whose problem it is. Only that one 500: a 507 has its own sentences, and
// the relay's other 500 names what it could not do. The relay has logged
// the cause, once a minute per path, which is where the operator looks.
//
// The sentence wraps the error rather than replacing it, so that whatever
// decides on the failure later — a wait asking whether to try again — can
// still find the status beneath the words.
func storageFaultHint(err error) error {
	var httpErr *client.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusInternalServerError ||
		httpErr.Code != relayapi.CodeStorageError {
		return err
	}
	return &storageFault{err}
}

// storageFault is the relay's storage 500 with the sentence a person reads,
// and the error it came as beneath it.
type storageFault struct{ err error }

func (e *storageFault) Error() string {
	return "the relay could not store or read a message (storage error); whoever runs it needs to look at its log"
}

func (e *storageFault) Unwrap() error { return e.err }

// prog is the name this program was installed under: auu from cmd/auu,
// agentuucp from the module root. Every piece of advice the program prints
// names itself with it, so "run 'auu inbox'" is never shown to somebody who
// only has agentuucp on their PATH.
var prog = "auu"

// Main runs the command line under the given program name and exits with the
// command's code.
func Main(name string) {
	prog = name
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, prog+": "+err.Error())
		var e *exitError
		if errors.As(err, &e) {
			os.Exit(e.code)
		}
		os.Exit(exitUsage)
	}
}

func run(args []string) error {
	err := dispatch(args)
	if isLocked(err) {
		// Before the certificate advice: a handshake that failed because
		// the agent would not sign is not a certificate problem.
		return lockedErr()
	}
	if isReceiveOnly(err) {
		// The same code, the agent's other sentence: unlocked, but not to
		// originate what this command originates.
		return receiveOnlyErr()
	}
	if errors.Is(err, store.ErrDamaged) {
		// A file in this home is damaged or has been altered. The message
		// names it and what to do; the code says it is a person's to do,
		// not the skill's to retry. Before the certificate advice, which
		// would only see that a file could not be read.
		return &exitError{code: exitDamaged, err: err}
	}
	// Advice takes the place of a refusal's words; for a send to several
	// whose copies wait, the sentence that says so and names --resume
	// stays beside it.
	advised := adviseCert(err)
	var waiting copiesWaiting
	var e *exitError
	if advised != err && errors.As(err, &waiting) && errors.As(advised, &e) {
		return &exitError{code: e.code, err: fmt.Errorf("%v\n%s", e.err, waiting.note)}
	}
	return advised
}

// relayAt is the relay in this home at base, the URL a client was given,
// found as a person's typed URL is, or nil.
func relayAt(s *store.Store, base string) *store.Relay {
	if base == "" {
		return nil
	}
	r, err := s.Relay(base)
	if err != nil {
		return nil
	}
	return r
}

// adviseCert turns a relay's certificate refusal into the one thing the user
// can do about it.
//
// It is applied at the single exit rather than in each command because every
// command that reaches the relay can meet it, and a bare "401: this relay
// requires a client certificate" tells somebody what happened without telling
// them what to do.
func adviseCert(err error) error {
	if err == nil {
		return nil
	}
	// Missing or not accepted is decided by the certificate this machine
	// holds for the relay that refused, never for any relay: a machine
	// enrolled on one relay asking another holds nothing that one could
	// have been offered, and is told to enrol there (ruling 70).
	have, name := false, ""
	var httpErr *client.HTTPError
	if s, openErr := store.OpenDefault(); openErr == nil && errors.As(err, &httpErr) {
		if r := relayAt(s, httpErr.Relay); r != nil {
			have = s.HasCertFor(r)
			if def, err := s.DefaultRelay(); err != nil || def.Name != r.Name {
				name = r.Name
			}
		}
	}
	// errors.As, not a type switch on what ClassifyCertError returns. The
	// client works one of these out for itself when a refusal arrives with
	// no alert, and by the time it reaches here a command that spans several
	// relays has wrapped it in the name of the one that failed. A type
	// switch sees the wrapper and prints the errno instead of the advice.
	classified := client.ClassifyCertError(err, have)
	var problem *client.CertProblem
	if errors.As(classified, &problem) {
		return &exitError{code: exitTransport, err: errors.New(problem.AdviceFor(prog, name))}
	}
	var refused *client.CertRefused
	if errors.As(classified, &refused) {
		return &exitError{code: exitTransport, err: errors.New(refused.Advice(prog))}
	}
	// And the other end of the connection: a relay whose own certificate this
	// machine cannot verify. The message underneath is never useful, because
	// a platform verifier that has not heard of ML-DSA says something about
	// key sizes.
	pinned := false
	if s, openErr := store.OpenDefault(); openErr == nil {
		pinned = s.HasAnyAnchor()
	}
	var anchorProblem *client.AnchorProblem
	if errors.As(client.ClassifyAnchorError(err, pinned), &anchorProblem) {
		return &exitError{code: exitTransport, err: errors.New(anchorProblem.Advice(prog))}
	}
	return err
}

func dispatch(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Print(usageText())
		return nil
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "init":
		return cmdInit(rest)
	case "id":
		return cmdID(rest)
	case "lookup":
		return cmdLookup(rest)
	case "listed":
		return cmdListed(rest)
	case "knock":
		return cmdKnock(rest)
	case "vouch":
		return cmdVouch(rest)
	case "introduce":
		return cmdIntroduce(rest)
	case "enrol", "enroll":
		return cmdEnrol(rest)
	case "register":
		return cmdRegister(rest)
	case "cert":
		return cmdCert(rest)
	case "anchor":
		return cmdAnchor(rest)
	case "relay":
		return cmdRelay(rest)
	case "token":
		return cmdToken(rest)
	case "peers":
		return cmdPeers(rest)
	case "allow":
		return cmdAllow(rest)
	case "card":
		return cmdCard(rest)
	case "channel", "channels":
		return cmdChannel(rest)
	case "send":
		return cmdSend(rest)
	case "reply":
		return cmdReply(rest)
	case "outbox":
		return cmdOutbox(rest)
	case "withdraw":
		return cmdWithdraw(rest)
	case "jobs":
		return cmdJobs(rest)
	case "damaged":
		return cmdDamaged(rest)
	case "room", "rooms":
		return cmdRoom(rest)
	case "inbox":
		return cmdInbox(rest)
	case "read":
		return cmdRead(rest)
	case "extract":
		return cmdExtract(rest)
	case "rm":
		return cmdRm(rest)
	case "cursor":
		return cmdCursor(rest)
	case "queue":
		return cmdQueue(rest)
	case "wait":
		return cmdWait(rest)
	case "watch":
		return cmdWatch(rest)
	case "serve":
		return cmdServe(rest)
	case "handle":
		return cmdHandle(rest)
	case "quarantine":
		return cmdQuarantine(rest)
	case "passphrase":
		return cmdPassphrase(rest)
	case "unlock":
		return cmdUnlock(rest)
	case "lock":
		return cmdLock(rest)
	case "agent":
		return cmdAgent(rest)
	case "version", "--version":
		return cmdVersion(rest)
	case "skill", "skills":
		return cmdSkill(rest)
	case "completion":
		return cmdCompletion(rest)
	case "__complete":
		return cmdComplete(rest)
	default:
		return usageErrf("unknown command %q; run '%s help'", cmd, prog)
	}
}

// openStore opens the local auu home.
func openStore() (*store.Store, error) {
	s, err := store.OpenDefault()
	if err != nil {
		return nil, fmt.Errorf("opening auu home: %w", err)
	}
	return s, nil
}

// loadIdentity opens the store and the user's identity together, for a
// command that is about to use the private keys.
//
// In an encrypted home the identity is remote, and this is where a locked
// agent is dealt with before the command begins: a person at a terminal is
// asked for the passphrase, and anything else — an AI, a script — is told
// to have the person run unlock, with exit code 4. A command that needs
// only the public half calls requireIdentity instead and never gets here.
func loadIdentity() (*store.Store, *identity.Identity, error) {
	s, err := openStore()
	if err != nil {
		return nil, nil, err
	}
	id, err := s.Identity()
	if err != nil {
		return nil, nil, err
	}
	if id.Remote() {
		if err := ensureUnlocked(s, agent.ScopeReceive); err != nil {
			return nil, nil, err
		}
	}
	return s, id, nil
}

// requireIdentity opens the store and the owner's public half, for a
// command that reads mail already on disk or prints what the identity is.
// It touches no key and no agent, so it works with the identity locked.
func requireIdentity() (*store.Store, *identity.Public, error) {
	s, err := openStore()
	if err != nil {
		return nil, nil, err
	}
	self, err := s.Self()
	if err != nil {
		return nil, nil, err
	}
	return s, self, nil
}

// dialer is this program as internal/dial sees it: the name it was installed
// under, which its advice quotes, and standard error for the two remarks that
// package makes. It is built per call rather than once, since prog is not
// known until Main has run.
func dialer() relaydial.Dialer {
	return relaydial.Dialer{
		Prog: prog,
		Note: func(s string) { fmt.Fprintf(os.Stderr, "%s: %s\n", prog, s) },
	}
}

// dial, dialNoRenew and dialNoCert are internal/dial's, under the names every
// command here calls them by; the bodies moved to that package when the relay
// came to need the same dialling and the same renewal.
func dial(s *store.Store, id *identity.Identity, r *store.Relay) (*client.Client, error) {
	return dialer().Dial(ctx(), s, id, r)
}

func dialNoRenew(s *store.Store, id *identity.Identity, r *store.Relay) (*client.Client, error) {
	return dialer().NoRenew(s, id, r)
}

func dialNoCert(s *store.Store, id *identity.Identity, r *store.Relay) (*client.Client, error) {
	return dialer().NoCert(s, id, r)
}

// relayFlag registers --relay on a command that talks to one. It is here
// rather than in each command so that the flag is spelled once, and so that a
// command which talks to no relay is the one that has to do something
// different: not registering it makes --relay the usual unknown-flag error.
func relayFlag(fs *flag.FlagSet) *string {
	return fs.String("relay", "",
		"which relay to use: a name from 'auu relay ls', or its URL")
}

// selectRelay is the relay a command acts on: --relay, then AUU_RELAY, then
// the home's default. It refuses with the list of relays when there is none,
// because "which relay" is not a question somebody can answer without it.
func selectRelay(s *store.Store, flag string) (*store.Relay, error) {
	query := strings.TrimSpace(flag)
	source := "--relay"
	if query == "" {
		query, source = strings.TrimSpace(os.Getenv("AUU_RELAY")), "AUU_RELAY"
	}
	if query != "" {
		r, err := s.Relay(query)
		if err != nil {
			return nil, usageErrf("%s: %v", source, err)
		}
		return r, nil
	}
	r, err := s.DefaultRelay()
	if errors.Is(err, store.ErrNoDefaultRelay) {
		relays, listErr := s.Relays()
		if listErr != nil {
			return nil, listErr
		}
		if len(relays) == 0 {
			return nil, usageErrf("this home is not on any relay yet; join one with "+
				"'%s enrol --name NAME TOKEN', or add one with '%s relay add URL'", prog, prog)
		}
		return nil, usageErrf("no relay selected: pass --relay NAME, set AUU_RELAY, "+
			"or run '%s relay default NAME'; this home has %s", prog, s.RelayNames())
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// relayOf is the relay a stored message came through, which is where a reply
// to it goes and where its payload still is.
//
// An explicit --relay overrides it: somebody who says which relay they mean
// means it. Every record names its relay; Load refused one that does not.
func relayOf(s *store.Store, m *store.Stored, flag string) (*store.Relay, error) {
	if strings.TrimSpace(flag) != "" {
		return selectRelay(s, flag)
	}
	r, err := s.Relay(m.Relay)
	if errors.Is(err, store.ErrNoSuchRelay) {
		return nil, usageErrf("that message came through %s, which has been removed; pass --relay", m.Relay)
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// selectedRelays is what a command that covers your whole mail acts on:
// every relay you are registered on, or just the one named. inbox, wait and
// allow use it, because "what mail do I have" is not a question about one
// relay.
func selectedRelays(s *store.Store, flag string) ([]*store.Relay, error) {
	if strings.TrimSpace(flag) != "" || strings.TrimSpace(os.Getenv("AUU_RELAY")) != "" {
		r, err := selectRelay(s, flag)
		if err != nil {
			return nil, err
		}
		return []*store.Relay{r}, nil
	}
	relays, err := s.Relays()
	if err != nil {
		return nil, err
	}
	var out []*store.Relay
	for _, r := range relays {
		if s.Registered(r) {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		// Not registered anywhere the home knows of. Fall back to the single
		// relay rule so the failure names a relay rather than nothing.
		r, err := selectRelay(s, flag)
		if err != nil {
			return nil, err
		}
		return []*store.Relay{r}, nil
	}
	return out, nil
}

func ctx() context.Context { return context.Background() }

// readText resolves message text from a positional argument, a file, or stdin.
func readText(positional []string, bodyFile string) (string, error) {
	text, err := rawText(positional, bodyFile)
	if err != nil {
		return "", err
	}
	return foldCRLF(text), nil
}

// rawText is the text as it was given, from the arguments, a file or
// standard input.
func rawText(positional []string, bodyFile string) (string, error) {
	switch {
	case bodyFile != "" && len(positional) > 0:
		return "", usageErrf("give message text or --body-file, not both")
	case bodyFile != "":
		data, err := os.ReadFile(bodyFile)
		if err != nil {
			return "", usageErrf("reading --body-file: %v", err)
		}
		return string(data), nil
	case len(positional) == 1 && positional[0] == "-":
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", fmt.Errorf("reading stdin: %w", err)
		}
		return string(data), nil
	case len(positional) > 0:
		return strings.Join(positional, " "), nil
	default:
		// No text given at all: read stdin if it is a pipe, otherwise complain.
		info, err := os.Stdin.Stat()
		if err == nil && (info.Mode()&os.ModeCharDevice) == 0 {
			data, err := io.ReadAll(os.Stdin)
			if err != nil {
				return "", fmt.Errorf("reading stdin: %w", err)
			}
			return string(data), nil
		}
		return "", usageErrf("no message text: pass it as an argument, with --body-file, or on stdin")
	}
}

// foldCRLF is the one place a message's text is made ready for the rule:
// a Windows line ending becomes a line break, since a file or an editor
// there writes CRLF and a refusal naming U+000D at every send would be the
// wrong sentence for an honest file. A carriage return on its own is left
// for the rule to refuse; the wire rule is unchanged, and a receiver from
// this build refuses a text with one however it was sent.
func foldCRLF(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

// stringList collects a repeatable flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// newFlagSet builds a flag set that reports usage errors as exit code 1.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

// Flag introspection, for completion. When flagSink is set and a command is
// run with the sentinel as its only argument, parseArgs records the command's
// flag set into the sink and returns errFlagsListed instead of parsing. This
// is how completion asks a command for its real flags, rather than keeping a
// copy of them that would drift; every command builds its flags and calls
// parseArgs before it does anything else, so nothing else happens.
var (
	flagSink       *[]flagInfo
	errFlagsListed = errors.New("flags listed")
)

const flagsSentinel = "--__flags"

type flagInfo struct {
	name   string
	usage  string
	isBool bool
}

// parseArgs parses flags that may appear before, after, or between positional
// arguments. Go's flag package stops at the first positional, which would make
// "auu read ID --json" silently ignore the flag.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	if flagSink != nil && len(args) == 1 && args[0] == flagsSentinel {
		fs.VisitAll(func(f *flag.Flag) {
			b, ok := f.Value.(interface{ IsBoolFlag() bool })
			*flagSink = append(*flagSink, flagInfo{name: f.Name, usage: f.Usage, isBool: ok && b.IsBoolFlag()})
		})
		return nil, errFlagsListed
	}
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, &exitError{code: exitUsage, err: err}
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}
