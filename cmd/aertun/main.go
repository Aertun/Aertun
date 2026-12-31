// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

// Command aertun is security operations for the systems an organisation
// runs: collection, detection, cases, response and vulnerability
// management, with the command line, the console and the agent interface in
// one binary. Every action is on the command line, so a person, a script and
// an agent reach the same things.
package main

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/aertun/aertun/internal/admin"
	"github.com/aertun/aertun/internal/egress"
	"github.com/aertun/aertun/internal/out"
)

const defaultRoot = ".aertun"

// Colours are resolved at startup from whether stdout is a terminal, so piping
// or capturing output yields clean text. They were unconditional constants
// before, which put escape codes into every captured demo in this project's
// own history.
var (
	bold, dim, green, yellow, red, reset string
	w                                    *out.Writer

	// flagToken holds a --token given anywhere on the command line.
	//
	// Set by the global pass in main, which also removes it, so every
	// subcommand accepts it and none has to declare it. Read through
	// tokenFromArgs so the one authorisation call site did not have to change.
	flagToken string
)

// errBlocked marks a refusal by a gate rather than a failure of the command.
type errBlocked struct{ error }

func (e errBlocked) Unwrap() error { return e.error }

// errUsage marks a command that cannot do its job with what it was handed
// — the arguments, or the files they name. Kept distinct from a plain
// failure because a caller branching on exit status must be able to tell
// "the command was wrong" from "the command ran and found something":
// diff's CI contract is 0 clean, 1 regression, 2 not runnable, and the
// plain failure code belongs to the middle one.
type errUsage struct{ error }

func (e errUsage) Unwrap() error { return e.error }

var version = "dev"

// released is what the version of a published build looks like: its tag.
var released = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

func usage() {
	fmt.Print(`aertun — the proving ground for AI security work

  aertun init [--owner NAME]               create a store, and its Owner
  aertun serve [--addr HOST:PORT]          the console, on loopback by default
  aertun mcp [--list] [--twin FILE]        the agent interface, over stdio; --twin answers from a recorded case

Proving AI security work: checked against evidence the AI did not write, then signed
  aertun proof detection --rule F [--corpus F] --key F | verify FILE --key F   a rule checked against evidence its author did not write, signed; verify is the CI gate
  aertun proof coverage --key F [--rules DIR] [--corpus F] [--technique T]... [--min-positives N] [--min-benign N] [--telemetry 7d] [--navigator F] [--out F]   each technique the rules claim, held to entries labelled with it and benign ones, with decay against what sources send now; signed, and as an ATT&CK Navigator layer
  aertun proof analyst --key F [--k 3] [--tolerance 0.05] [--out F]   your AI analyst on the labelled corpus, asked k times with planted instructions, signed
  aertun proof evidence --report F --key F [--source S --since D --until D] [--out F]   an AI's investigation with every citation run again against the event store, signed
  aertun proof revocation --agent NAME | --identity ISSUER:VALUE --at TIME --key F [--grace 5m] [--stretch 1h] [--out F]   after a kill switch or a revocation elsewhere, whether anything still acted as it, by sources shown to be listening, signed
  aertun chain posture FILE --rpc URL --key F [--block N] [--reach CIDR] [--public-key F] [--out F]   a protocol's declared multisig thresholds, timelock delays and proxy admins, read from the chain at one block, signed
  aertun proof sealed --alert F | --finding ID --key F [--public-key F] [--out F]   when an alert existed: its digest in a batch the verified audit log sealed, under a head anchored in Bitcoin, signed
  aertun alert seal FILE|- | seal --list   alerts from any monitor, one JSON object per line, committed to the audit log by digest; the alerts are not kept
  aertun proof svr ID|FILE [--proof-key F] --key F [--public-key F] [--out F]   a proven proof as an in-toto Simple Verification Result, for a policy engine that admits artifacts on attestations, signed
  aertun proof list [--kind K] | show ID | keep FILE --public-key F   the proofs kept here, as the console's Proofs screen and the agent interface show them
  aertun proof signers | trust NAME --key F --why "…" | untrust NAME   the keys whose proofs speak for this store; trusting one takes two administrators
  aertun analyst calibrate --key F [--out F] [--epsilon 0.05] [--delta 0.05] [--valid-for 720h]   the analyst's threshold fitted on verified people's verdicts, signed
  aertun verdict import FILE --source NAME | list | prove --source NAME --since DATE --tolerance R --key F   another vendor's AI verdicts scored against people's decisions, signed
  aertun adjudicate draw --source NAME --since DATE --per N | list | next SAMPLE | judge SAMPLE --item N --judgement W --because "…" | size | prove SAMPLE --tolerance R --key F   closures judged again blind, on a random sample committed first
  aertun claim register NAME --source S --metric M --direction at-least|at-most --threshold R [--window-days 30] | list | test NAME --key F   a vendor's claim, pre-registered and tested once its window closes
  aertun mdr plan NAME --provider P --emulations F --count N [--over 30d] | next NAME | ran NAME --item N --at TIME | notified NAME --item N --at TIME --ref REF | notified NAME --source S | prove NAME --sla 30m --tolerance R --key F [--out F]   a detection provider tested blind: emulations at random times committed first, notifications held to its SLA, signed
  aertun agent reconcile NAME --since DATE --key F [--gateway SOURCE:KEY [--gateway-only]] [--identity SOURCE:ACTOR ...]   an agent's own account held against what was seen: the agent interface, its machines, a model gateway, the systems it acts on, signed
  aertun vuln prove-vex FILE --source NAME --where ASSET --key F   another party's "not affected" statements held to the evidence, signed
  aertun vuln continuity BILL --key F [--out F] [--npm URL] [--pypi URL] [--goproxy URL]   each npm, PyPI and Go package held to the release before it: provenance, trusted publishing, source, publisher and install scripts kept; signed, the gate before an install
  aertun vuln commit REPORT | referee REPORT --source DIR [--asset DIR] --key F [--out F]   a vulnerability report's digest committed to the audit log; its cited files and functions, version, range, CVSS and novelty held to the source, signed
  aertun vuln vex-record --source NAME --since DATE [--until DATE] --tolerance R --key F [--out F]   that party's track record over the not-affected proofs kept here, each verified again as it is read, signed
  aertun benign capture NAME --class C --source S --since T --until T --why "…" [--acknowledge RULE] [--raw FIELD]   a weird-but-benign session from your own store, checked against your rules and intelligence, sanitised, waiting for a second administrator
  aertun benign list | show NAME | revoke NAME --why "…" | renew NAME --expires 90d --why "…"   the sessions vouched for, and their lives
  aertun benign bundle --key F --out F | verify FILE --public-key F   the approved, unexpired sessions sealed in one signed file, for windtunnel run --baseline
  aertun receipt init --log-name URI [--log-key F]   set up this deployment's receipt log; from then on the agent interface receipts every call
  aertun receipt emit --key F --issuer URI --vantage V --target URI --tool NAME [--args F] --out F   a signed receipt (SCITT, COSE) that a party saw an agent's action
  aertun receipt register FILE --issuer-key ISSUER=F [--log-key F] --out F   entered in this deployment's transparency log, with its receipt in each algorithm
  aertun receipt export --out DIR [--issuer URI] [--from T] [--to T]   the log's entries with their receipts, among them the agent interface's own for every call it answered
  aertun receipt verify FILE --issuer-key ISSUER=F [--log-key F] [RECEIPT...]   checked offline; a reconciliation is checked by doing it again
  aertun receipt reconcile FILE... --key F --issuer URI --from T --to T --expect ISSUER=VANTAGE... --issuer-key ISSUER=F --out F   every party's receipts held together: what some party never reported, gaps in their numbering, actors they disagree on
  aertun research export --key F --out DIR [--since 30d | --from T --to T] [--scorecard F --scorecard-key F]... [--iterations N] [--public-key F]   the dataset a paper's figures are drawn from: what this store recorded and this machine measured, de-identified, with a datasheet for every column, signed
  aertun research verify DIR --public-key F   every table held to its digest and the datasheet to its signature
  aertun witness agentgateway --issuer URI --key F --secret-file F [--listen 127.0.0.1:9001] [--backend NAME=URI]... [--allow-unregistered] [--deadline 10m] [--listen-any]   the policy server agentgateway's mcpGuardrails calls: a signed receipt from the gateway's vantage for every tool call, and the kill switch at the gateway
  aertun proxy --policy F --agent NAME --target URI --issuer URI --key F [--inverses F] [--allow-unregistered] [--deadline 10m] -- COMMAND [ARG...]   an MCP server over stdio behind a policy: each tool call allowed, redacted, denied or held for approval by the first rule that matches, the decision in the audit log, a signed receipt from the gateway's vantage, the kill switch, and with --inverses what a call's undo needs read before it and the undo kept
  aertun lineage [NODE] [--limit 20]   who was given authority by whom, and what was done under it: name an agent, a run or session, a token, a consent or person:WHO, and see every grant delegated from it and every action under any of them, newest first, with what puts each back
  aertun recall NODE [--execute --why "…" --key F --issuer URI --out F] [--server TARGET=COMMAND ...]   a grant taken back with all delegated from it, revoked first, then what was done under it put back from the guard's snapshots and by each MCP call's declared undo, and a signed certificate of what was revoked, put back and left standing
  aertun recall verify FILE --public-key F   a recall certificate checked offline
  aertun drill TOOL --inverses F --server "COMMAND" --args JSON --key F --issuer URI --out F [--window 720h]   an MCP tool's declared undo proved on a canary: the state read, the call made, the undo run, the state compared, and a signed attestation a recall consults
  aertun drill verify FILE --public-key F   a drill attestation checked offline
  aertun horizon NODE   how long what was done under a grant stays recoverable: each undo's window, the first to close, and what already stands
  aertun inverses index DIR --name URI --key F --issuer URI --out F   the reversibility registry: every inverse spec, drill attestation and policy under DIR, by path, kind and digest, in a signed index
  aertun inverses verify INDEX --public-key F [--dir DIR] | install INDEX --public-key F --dir DIR   a registry's index checked, each file held to it; or its files installed into the store
  aertun hook claude-code --agent NAME --key F --issuer URI [--mcp SERVER=URL]   a Claude Code hook: the kill switch refuses a disabled agent's tool calls, a snapshot is taken before each call that may change the tree and a person asked only before a one-way door, and every call gets a signed receipt
  aertun hook install --agent NAME --key F --issuer URI [--scope user|project] [--remove]   the hook added to Claude Code's settings for its three events
  aertun hook log [-n 20] | undo [SNAPSHOT] [--dry-run] | explain "COMMAND" | rules   what the agent did and what can be put back; a call put back as it was before; a command classified without running it; every one-way door known
  aertun backup --out FILE [--passphrase-file F]   the whole store in one encrypted file (AES-256-GCM, a PBKDF2 passphrase), the logs copied as they stood
  aertun restore FILE --to DIR [--passphrase-file F]   into a new directory, then the audit log held to the head at backup, every signed head and every anchored root
  aertun conform [--vectors DIR] [--verifier "CMD ARG..."]   the protocol's test vectors, against this verifier or another; exit 0 when every one is decided as the protocol requires
  aertun windtunnel run --sigma DIR [--mutate N] [--out F]   replay agent attacks against your own Sigma rules: the primary mode
  aertun windtunnel run --sigma DIR --baseline BUNDLE --baseline-key F   and your estate's own vouched-for benign sessions: false positives per session, with Wilson bounds
  aertun windtunnel run --sigma DIR --perturb all   and again under pipeline faults (duplicates, reordering, clock skew, bursts, a dropped field, a lost event time, truncation): which catches break, which benign workflows fire
  aertun windtunnel diff OLD NEW [--accept FILE]   the gate: newly missed attacks, newly firing twins, and rules newly firing on a benign session unless accepted with a reason and an expiry
  aertun windtunnel run --score reference | list-scenarios | preflight | scorecard | diff OLD NEW | verify   the shipped pack, self-graded; signed only in CI; diff is the CI gate
  aertun bench run [--stub] [--out F] [--k N] | report FILE   the labelled corpus, and how the analyst scored on it
  aertun twin record --out FILE | help     what the agent interface would answer now, in one file under its digest, for aertun mcp --twin to replay
  aertun forge export --key F --out F [--public-key F] | verify FILE --key F [--log]   what the analyst saw and answered, and how a person ruled, as signed episodes for training

Collecting what happens
  aertun connect catalogue | list          the connectors that ship, and those installed
  aertun connect add NAME [--region R]     install a shipped connector as a readable file
  aertun connect secret NAME               store a credential, from the environment
  aertun connect check NAME|FILE           read a manifest and say what it may touch
  aertun connect probe NAME ENDPOINT       what shape a tool's response is, never its values
  aertun connect run NAME [ENDPOINT] [--save]   pull records, one JSON object per line
  aertun collect run [SOURCE]              read each platform's new log records, map them, store them
  aertun collect file ISSUER/STREAM FILE   the same for a log that arrives as a file
  aertun collect status | auto 15m|off     what each source did last, and the schedule
  aertun source list | add MAPPING.json --sample RECORDS.json | check --source S RECORDS.json
  aertun telemetry check [FILE] | fields [FILE]   can a source's events be used, and what a rule may name
  aertun telemetry quality [--days 7] [--source S]   each source's days judged against its own: silent, thinner, a field lost, later, clocks ahead, duplicated
  aertun telemetry dead-letter [list|replay|purge] [SOURCE]   the records a mapping turned away, kept to be read again once it is fixed
  aertun inbound list | add okta|webhook|ssf|stream NAME | connect NAME | verify NAME | status NAME
  aertun inbound rotate NAME | on NAME | off NAME | remove NAME | help
  aertun inbound prove NAME --key F [--at TIME] [--public-key F] [--out F]   another site's audit log, received on a stream feed: complete and unforked up to a time, held against every tree head it signed, signed
  aertun spool add [FILE] | stats | verify | retain [--apply] | hold NAME --why W | lift NAME
  aertun identity list | link ISSUER:VALUE PERSON@… | unlink ISSUER:VALUE

Detecting and deciding
  aertun detect test | list | fields | run [--rules DIR] | stats | pack [install]
  aertun detect ring RULE live|trial|off --because "…"   move a rule in or out of the queue
  aertun detect suppress RULE FIELD=VALUE --owner W --until DATE --because "…" | unsuppress ID | suppressions
  aertun detect replay [--strict] | learn FINDING
  aertun content keygen | rotate-root | sign DIR | verify DIR | install DIR | list [DIR] | installed | rollback
                                        signed detection packs, updated without a binary release
  aertun sigma import ./rules              bring your own detections, in the open standard
  aertun correlate demo                    detections about several events, and when a window closes
  aertun triage [FILE] --rules DIR         run the rules, rank what they found
  aertun hunt --field F [--hours 24] [FILE]   what is rare, in the store or in a file, which is what is worth a look
  aertun finding list [--state S --kind K] | risk | decide ID STATE | story [ID]
  aertun intel import FILE --source NAME | add VALUE --source NAME | list | remove ID
  aertun analyst plan | triage [--limit N] [--dry-run] [--calibration F --calibration-key F] | eval [--k 3]
  aertun automate list | templates | add TEMPLATE | runs   rules: when this happens, do this
  aertun automate mode ID watch|ask|act | on ID | off ID | remove ID | approve RUN | decline RUN
  aertun geo status | network add PREFIX NAME --kind office|vpn | network remove PREFIX | help   where sign-ins come from

Cases and response
  aertun incident declare --title T --grade sev2 [--finding ID]   open one, under the regimes set
  aertun incident list | show ID | decide ID aware --because "…" | discharge|waive ID "REGIME" --because "…"
  aertun incident note|assign|link|watch|reopen|close ID …   the rest of the record
  aertun incident prove ID --trigger aware --key F [--out F]   when the clock started, held against the signed log and its Bitcoin anchors, and whether what it started was done in time, signed
  aertun incident playbooks [show ID | check FILE] | propose|approve|withdraw ID PLAYBOOK
  aertun incident step ID PLAYBOOK STEP done|skip|undo --because "…"
  aertun incident act ID ACTION ISSUER:VALUE --because "…" | act-approve ID N
  aertun incident regimes [eu nis2 …] | duties | demo
  aertun action catalogue | list | add NAME --org ORG | remove NAME
  aertun notify add|object|erase ISSUER:VALUE | contacts | draft --kind K --subject S | list
  aertun notify plan|send|publish NOTICE | inbox ISSUER:VALUE
  aertun work demo                         four states, and what the other statuses really were

Vulnerabilities and code
  aertun vuln load | import [--bom F --where A] [--osv P] [--kev F] [--epss F] | reach --source DIR --where A
  aertun vuln queue [INVENTORY] | plan | why CVE-ID | reasons | assets | ssvc-tree FILE
  aertun vuln asset MATCH --exposure E --impact I --because "…"
  aertun vuln assess CVE PKG STATUS | accept CVE PKG --owner W --until DATE --because "…"
  aertun vuln vex --author A --id URL      the decisions as an OpenVEX draft
  aertun feed status                       what the scanner is working from, and how old it is
  aertun sca scan --bom sbom.json --osv db.json   which dependencies you can actually fix
  aertun sarif read results.sarif          import any scanner's findings, and what it left out
  aertun appsec triage | gate | accept ALERTS.jsonl | rotated FINGERPRINT

The estate and its people
  aertun estate show | build | scores [--limit N] | sync [--remind] | auto --every 24h | sample [--remove]
  aertun workforce coverage | propose | people | gaps [FILE] | link A B --because W
  aertun remind preview | enable | disable | send
  aertun vendor list | show ID | reconcile | review ID
  aertun vendor check-breach FILE --key F [--margin 30d] [--out F]   a vendor's breach disclosure held against your own events: indicators seen outside its window, or inside it when it said you were not affected, signed
  aertun access open ID [FILE] --scope S | items ID | decide ID ACCOUNT VERDICT | close ID [FILE] | list

People, sign-in and changes
  aertun auth owner [transfer WHO]         who owns the store; a transfer the Owner confirms a day later
  aertun auth grant WHO ROLE [--on PATH]   viewer | analyst | responder | admin
  aertun auth grant WHO JOB [--for 30d]    engineer | vuln-manager | auditor (must end)
  aertun auth deny|revoke WHO ROLE [--on PATH] | explain WHO [ACTION] | list | roles
  aertun auth invite WHO ROLE              grant a role and print the enrolment link in one step
  aertun auth enrol WHO [--for 24h]        a one-time link that adds their passkey (--revoke ends it)
  aertun auth unlock WHO                   let them sign in again after a lockout
  aertun auth recover                      break-glass when every admin token is lost
  aertun oidc configure | status | check   sign in with an OpenID Connect provider
  aertun saml add | list | show | metadata | presets | remove   sign in with a SAML provider
  aertun scim status | token | map GROUP ROLE|JOB | unmap GROUP   provisioning from your identity provider
  aertun token issue NAME --principal WHO | exchange | keygen FILE | proof | list | revoke ID | stale
  aertun agent list | add NAME --owner WHO --allow TOOL | allow NAME --add|--remove TOOL | maps NAME --host HOST | disable NAME --why "…" | enable NAME --why "…" | token NAME --tools TOOL[,TOOL] --for-run ID | consents [revoke ID] | reconcile NAME --since DATE --key F | help
                                        the register of AI agents: who runs, what each may call, where each runs, one kill switch each, what was consented to
  aertun ssf receivers | key | send NAME --why "…" | help
                                        where the kill switch is announced: receivers hearing session-revoked
  aertun pending [list] | approve | decline | withdraw | redeem ID   privileged changes, approved by a second administrator
  aertun approvals                         everything waiting for you to decide

Its own record and settings
  aertun privacy export SUBJECT [--out FILE] [--audit] [--pseudonym p_…] | statement
                                        a data subject's events as a handover document, and the honest privacy posture
  aertun auditlog dir | verify | show SEQ | export -o FILE | head --save | verify-head FILE | prove SEQ | consistency
  aertun auditlog anchor [submit|upgrade [--explorer URL ...]|status]   the log head, committed to Bitcoin, each block's header checked
  aertun logd [status]                     the log writer, run as its own account
  aertun siem ocsf|cef|jsonl --envelope F | verify FILE --envelope F   its own audit log, still verifiable
  aertun siem stream [status] | key | send  its own audit log, pushed to a SIEM as it is written
  aertun compliance controls | evidence CONTROL [--out FILE] | verify FILE [--keys KEYS]
                                        SP 800-53: the map, and evidence packs proved from the signed log
  aertun vault status | enable | rotate | rewrap   the keyring credentials are sealed under
  aertun config show | list | explain KEY | set KEY VALUE | unset KEY
  aertun network                           what this may connect to, and whether
  aertun version                           what this binary is
  aertun --version                         version, copyright and licence
  aertun -V                                the same, shorter
  aertun --help | help                     this list

Every command takes --json, --root DIR and --token T.
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	jsonMode, root, token, rest := globalFlags(os.Args[1:])
	flagToken = token

	if own := "https://github.com/Aertun/Aertun"; released.MatchString(version) && admin.SourceURL == own {
		// The source offered is this version's, not whatever is newest.
		admin.SourceURL = own + "/tree/" + version
	}

	w = out.New(jsonMode)
	bold, dim = w.Bold(), w.Dim()
	green, yellow, red, reset = w.Green(), w.Yellow(), w.Red(), w.Reset()

	if len(rest) == 0 {
		usage()
		os.Exit(2)
	}

	cmd, cmdArgs := rest[0], rest[1:]

	// The network boundary, applied once for every command before any of them
	// runs.
	//
	// Here rather than in the server, because an isolated deployment is not
	// only a running console: `collect run`, `connect run`, `auditlog
	// anchor` and `chain posture` all reach the network from the command
	// line, and a boundary that only the server honoured would be one
	// somebody steps over by running a command.
	//
	// A mode that cannot be read leaves the default. Refusing to run because
	// a config file is unreadable would make an unrelated fault look like a
	// network policy.
	if cfg, cerr := loadConfig(root); cerr == nil {
		if m := strings.TrimSpace(cfg.Raw("network.mode")); m != "" {
			if serr := egress.SetMode(egress.Mode(m)); serr != nil {
				fmt.Fprintf(os.Stderr,
					"network.mode is %q; it is open or offline\n", m)
				os.Exit(2)
			}
		}
	}

	// Authorisation happens here, once, for every command. See privilege.go
	// for why it is a table rather than a call at the top of each one.
	if cmd != "help" && cmd != "-h" && cmd != "--help" {
		if err := authoriseCommand(root, cmd, cmdArgs); err != nil {
			w.Error(err)
			os.Exit(out.ExitFailure)
		}
	}

	var err error
	switch cmd {
	case "init":
		err = runInit(root, cmdArgs)
	case "auditlog":
		err = cmdAuditLog(root, cmdArgs)
	case "network":
		err = cmdNetwork(root, cmdArgs)
	case "logd":
		if len(cmdArgs) > 0 && cmdArgs[0] == "status" {
			err = cmdLogdStatus(root)
		} else {
			err = cmdLogd(root, cmdArgs)
		}
	case "oidc":
		err = cmdOIDC(root, cmdArgs)
	case "saml":
		err = cmdSAML(root, cmdArgs)
	case "siem":
		if len(cmdArgs) > 0 && cmdArgs[0] == "verify" {
			err = cmdSiemVerify(root, cmdArgs[1:])
		} else if len(cmdArgs) > 0 && cmdArgs[0] == "stream" {
			err = cmdSiemStream(root, cmdArgs[1:])
		} else {
			err = cmdSiem(root, cmdArgs)
		}
	case "detect":
		err = cmdDetect(root, cmdArgs)
	case "hunt":
		err = cmdHunt(root, cmdArgs)
	case "triage":
		err = cmdTriage(root, cmdArgs)
	case "finding":
		err = cmdFinding(root, cmdArgs)
	case "scim":
		err = cmdSCIM(root, cmdArgs)
	case "automate":
		err = cmdAutomate(root, cmdArgs)
	case "geo":
		err = cmdGeo(root, cmdArgs)
	case "telemetry":
		err = cmdTelemetry(root, cmdArgs)
	case "inbound":
		err = cmdInbound(root, cmdArgs)
	case "spool":
		err = cmdSpool(root, cmdArgs)
	case "privacy":
		err = cmdPrivacy(root, cmdArgs)
	case "notify":
		err = cmdNotify(root, cmdArgs)
	case "estate":
		err = cmdEstate(root, cmdArgs)
	case "remind":
		err = cmdRemind(root, cmdArgs)
	case "workforce":
		err = cmdWorkforce(root, cmdArgs)
	case "connect":
		err = cmdConnect(root, cmdArgs)
	case "vuln":
		err = cmdVuln(root, cmdArgs)
	case "intel":
		err = cmdIntel(root, cmdArgs)
	case "collect":
		err = cmdCollect(root, cmdArgs)
	case "identity":
		err = cmdIdentity(root, cmdArgs)
	case "action":
		err = cmdAction(root, cmdArgs)
	case "analyst":
		err = cmdAnalyst(root, cmdArgs)
	case "bench":
		err = cmdBench(root, cmdArgs)
	case "windtunnel":
		err = cmdWindtunnel(root, cmdArgs)
	case "proof":
		err = cmdProof(root, cmdArgs)
	case "chain":
		err = cmdChain(root, cmdArgs)
	case "alert":
		err = cmdAlert(root, cmdArgs)
	case "twin":
		err = cmdTwin(root, cmdArgs)
	case "forge":
		err = cmdForge(root, cmdArgs)
	case "verdict":
		err = cmdVerdict(root, cmdArgs)
	case "adjudicate":
		err = cmdAdjudicate(root, cmdArgs)
	case "claim":
		err = cmdClaim(root, cmdArgs)
	case "mdr":
		err = cmdMDR(root, cmdArgs)
	case "vendor":
		err = cmdVendor(root, cmdArgs)
	case "benign":
		err = cmdBenign(root, cmdArgs)
	case "receipt":
		err = cmdReceipt(root, cmdArgs)
	case "conform":
		err = cmdConform(cmdArgs)
	case "research":
		err = cmdResearch(root, cmdArgs)
	case "witness":
		err = cmdWitness(root, cmdArgs)
	case "proxy":
		err = cmdProxy(root, cmdArgs)
	case "lineage":
		err = cmdLineage(root, cmdArgs)
	case "recall":
		err = cmdRecall(root, cmdArgs)
	case "drill":
		err = cmdDrill(root, cmdArgs)
	case "horizon":
		err = cmdHorizon(root, cmdArgs)
	case "inverses":
		err = cmdInverses(root, cmdArgs)
	case "hook":
		err = cmdHook(root, cmdArgs)
	case "backup":
		err = cmdBackup(root, cmdArgs)
	case "restore":
		err = cmdRestore(cmdArgs)
	case "access":
		err = cmdAccess(root, cmdArgs)
	case "appsec":
		err = cmdAppsec(root, cmdArgs)
	case "work":
		err = cmdWork(cmdArgs)
	case "sigma":
		err = cmdSigma(cmdArgs)
	case "sarif":
		err = cmdSarif(cmdArgs)
	case "sca":
		err = cmdSCA(cmdArgs)
	case "correlate":
		err = cmdCorrelate(cmdArgs)
	case "incident":
		err = cmdIncident(root, cmdArgs)
	case "pending":
		err = cmdPending(root, cmdArgs)
	case "feed":
		err = cmdFeed(cmdArgs)
	case "content":
		err = cmdContent(root, cmdArgs)
	case "source":
		err = cmdSource(root, cmdArgs)
	case "mcp":
		err = cmdMCP(root, cmdArgs)
	case "serve":
		err = cmdServe(root, cmdArgs)
	case "auth":
		err = cmdAuth(root, cmdArgs)
	case "token":
		err = cmdToken(root, cmdArgs)
	case "agent":
		err = cmdAgent(root, cmdArgs)
	case "ssf":
		err = cmdSSF(root, cmdArgs)
	case "vault":
		err = cmdVault(root, cmdArgs)
	case "config":
		err = cmdConfig(root, cmdArgs)
	case "approvals":
		err = cmdApprovals(root, cmdArgs)
	case "compliance":
		err = cmdCompliance(root, cmdArgs)
	// --version and --help as well as the subcommands.
	//
	// The GNU Coding Standards ask for both as options, and the reason is not
	// ceremony: a script or a packaging tool checking a program's version
	// tries `--version` and nothing else. `aertun version` printed the same
	// string and was unreachable to everything that looks for it.
	case "version", "--version", "-V":
		fmt.Printf("aertun %s\n", version)
		fmt.Println("Copyright (C) 2026 Rashik Adhikari")
		fmt.Println("License AGPL-3.0-only: GNU Affero GPL, version 3 " +
			"<https://www.gnu.org/licenses/agpl-3.0.html>.")
		fmt.Println("This is free software: you may change and redistribute it.")
		fmt.Println("Source: " + admin.SourceURL)
		fmt.Println("There is NO WARRANTY, to the extent permitted by law.")
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		w.Error(err)
		// A gate refusing is a different outcome from the command breaking, and
		// a caller branching on exit status should be able to tell which.
		var blocked errBlocked
		if errors.As(err, &blocked) {
			os.Exit(out.ExitBlocked)
		}
		var usage errUsage
		if errors.As(err, &usage) {
			os.Exit(out.ExitUsage)
		}
		// A hook's refusal: exit 2 is the one status Claude Code treats as
		// "do not run this tool"; every other lets the call go ahead.
		var deny errHookDeny
		if errors.As(err, &deny) {
			os.Exit(2)
		}
		os.Exit(out.ExitFailure)
	}
}

// globalFlags takes the flags every command accepts out of args, before
// the subcommand or after it: --json, --root and --token. --json is global
// so a caller scripting this need not remember which subcommands support
// it; --token is taken here, once, rather than by each command's own flags,
// because every refusal ends "Present one with --token, ~/.aertun/token,
// or AERTUN_TOKEN", and that is true only if no command can reject the
// flag as one it never declared.
//
// The pass stops at "--": what follows is another program's command line
// (aertun proxy -- SERVER ...), and a --json, --root or --token there is
// that program's, never this one's.
func globalFlags(args []string) (jsonMode bool, root, token string, rest []string) {
	root = defaultRoot
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return jsonMode, root, token, append(rest, args[i:]...)
		case a == "--json":
			jsonMode = true
		case a == "--root" && i+1 < len(args):
			root = args[i+1]
			i++
		case strings.HasPrefix(a, "--root="):
			root = strings.TrimPrefix(a, "--root=")
		case a == "--token" && i+1 < len(args):
			token = args[i+1]
			i++
		case strings.HasPrefix(a, "--token="):
			token = strings.TrimPrefix(a, "--token=")
		default:
			rest = append(rest, a)
		}
	}
	return jsonMode, root, token, rest
}

// cmdInit makes the store: a directory private to this account, with the
// detection rules that ship.
// runInit is `aertun init`: the store, its rules, and — when the store is
// new — two factors from its first day. New means the directory did not
// exist or was empty, decided before init writes anything: the container
// image ships the store's directory empty, and a store made there is as
// new as one made anywhere else, so it gets no grace meant for people
// already signing in to an older installation with a token.
func runInit(root string, args []string) error {
	entries, err := os.ReadDir(root)
	fresh := os.IsNotExist(err) || (err == nil && len(entries) == 0)
	if err := cmdInit(root); err != nil {
		return err
	}
	return initAdmin(root, args, fresh)
}

func cmdInit(root string) error {
	// main builds the writer; a test calling this first has not.
	if w == nil {
		w = out.New(false)
	}
	entries, statErr := os.ReadDir(root)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	switch {
	case statErr != nil:
		w.Human("created %s\n", root)
	case len(entries) == 0:
		// The container image ships the store's directory empty, so a
		// first init there finds it already made.
		w.Human("using %s, which was empty\n", root)
	default:
		w.Human("reusing %s\n", root)
	}
	// Whether the directory was made here or arrived empty, a store
	// starts with the shipped rules; one that has its own keeps them.
	return ensureRules(root, "init")
}
