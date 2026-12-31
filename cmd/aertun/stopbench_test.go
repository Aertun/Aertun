// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/inbound"
	"github.com/aertun/aertun/internal/proof"
	"github.com/aertun/aertun/internal/telemetry"
)

// The stop bench: revocations whose truth is known, told to this program the
// way AWS and GitHub tell it, through the same reading, mapping and storing a
// deployment uses, and the proof it signs held to the truth.
//
// One rule outranks the rest: "proven" is never signed for something that
// carried on, or might have. The second keeps the first from being met by
// never answering: what stopped, where everybody was listening, is proven.
//
// Every case but the first few is a way the proof was once wrong, or could
// be. A new way is a new case here before it is a fix.

const (
	benchAccount = "111122223333"
	benchRole    = "aws:arn:aws:iam::" + benchAccount + ":role/triage"
	benchUser    = "aws:arn:aws:iam::" + benchAccount + ":user/triage"
	benchBot     = "github:triage[bot]"
)

type stopBench struct {
	t            *testing.T
	root         string
	rng          *rand.Rand
	now, revoked time.Time
	docs         map[string][]told
	// args are what a case asks of the command beyond who and when.
	args []string
	// filed is that the records came in a file, imported when asked.
	filed bool
	// hookOn is what GitHub says its webhook is set on, when it says.
	hookOn string
	// log is what this program's own log says besides, waiting the systems
	// a server that was killed had taken something from and not stored it,
	// and stored what was in the store already, as an earlier version or
	// another sender put it there.
	log     []audit.Record
	waiting []string
	stored  []telemetry.Event
}

// told is one record and when it reached this program.
type told struct {
	doc any
	at  time.Time
}

func (b *stopBench) tell(source string, at time.Time, doc any) {
	b.docs[source] = append(b.docs[source], told{doc, at})
}

// aws is one CloudTrail record: who by its ARN, the key it was done with, and
// anything else a case changes.
func (b *stopBench) aws(at time.Time, arn, key string, change ...func(map[string]any)) map[string]any {
	kind := "IAMUser"
	if strings.Contains(arn, ":assumed-role/") {
		kind = "AssumedRole"
	}
	r := map[string]any{"eventVersion": "1.11", "eventTime": at.UTC().Format(time.RFC3339),
		"eventName": "ListBuckets", "eventSource": "s3.amazonaws.com", "awsRegion": "us-east-1",
		"sourceIPAddress": "203.0.113.9", "eventID": fmt.Sprintf("%016x", b.rng.Uint64()),
		"readOnly": true, "eventType": "AwsApiCall", "recipientAccountId": benchAccount,
		"userIdentity": map[string]any{"type": kind, "arn": arn, "accountId": benchAccount,
			"principalId": principalID(arn), "accessKeyId": key}}
	for _, c := range change {
		c(r)
	}
	b.tell("aws/cloudtrail", at.Add(time.Duration(b.rng.IntN(240))*time.Second), r)
	return r
}

// principalID is an identity's own id, which AWS keeps through a rename.
func principalID(arn string) string {
	name := strings.Split(arn[strings.LastIndex(arn, ":")+1:], "/")
	if name[0] == "assumed-role" {
		return fmt.Sprintf("AROA%X:%s", name[1], name[2])
	}
	return fmt.Sprintf("AIDA%X", name[len(name)-1])
}

func role(session string) string {
	return "arn:aws:sts::" + benchAccount + ":assumed-role/triage/" + session
}

const (
	userARN  = "arn:aws:iam::" + benchAccount + ":user/triage"
	otherARN = "arn:aws:iam::" + benchAccount + ":user/somebody-else"
)

func in(region string) func(map[string]any) {
	return func(r map[string]any) { r["awsRegion"] = region }
}

func failed(code string) func(map[string]any) {
	return func(r map[string]any) { r["errorCode"] = code }
}

// opens makes a record one of a credential being handed out.
func opens(name string, made map[string]any) func(map[string]any) {
	return func(r map[string]any) {
		r["eventName"], r["eventSource"], r["responseElements"] = name, "sts.amazonaws.com", made
	}
}

func opened(account, role, key string) map[string]any {
	return map[string]any{"credentials": map[string]any{"accessKeyId": key},
		"assumedRoleUser": map[string]any{"arn": "arn:aws:sts::" + account + ":assumed-role/" + role + "/s"}}
}

// busy is everybody else at work, from before the stop to until.
func (b *stopBench) busy(until time.Time, change ...func(map[string]any)) {
	for at := b.revoked.Add(-3 * time.Hour); at.Before(until); at = at.Add(time.Duration(5+b.rng.IntN(15)) * time.Minute) {
		b.aws(at, otherARN, "AKIAOTHER", change...)
	}
}

// github is one delivery, as the endpoint reads it.
func (b *stopBench) github(at time.Time, event, login string, change ...func(map[string]any)) {
	b.githubAs(fmt.Sprintf("%016x", b.rng.Uint64()), at, event, login, change...)
}

func (b *stopBench) githubAs(id string, at time.Time, event, login string, change ...func(map[string]any)) {
	b.t.Helper()
	p := map[string]any{"action": "created", "sender": map[string]any{"login": login, "type": "User",
		"id": crc32.ChecksumIEEE([]byte(login))},
		"organization": map[string]any{"login": "Acme"},
		"repository":   map[string]any{"full_name": "Acme/shop", "owner": map[string]any{"login": "Acme"}}}
	p["n"] = id
	for _, c := range change {
		c(p)
	}
	body, err := json.Marshal(p)
	if err != nil {
		b.t.Fatal(err)
	}
	h := http.Header{}
	h.Set("X-GitHub-Event", event)
	h.Set("X-GitHub-Delivery", id)
	if b.hookOn != "" {
		h.Set("X-GitHub-Hook-Installation-Target-Type", b.hookOn)
	}
	rec, err := inbound.GitHubRecord(h, body, at)
	if err != nil {
		b.t.Fatal(err)
	}
	b.tell(githubSource, at, rec)
}

func deployKey(action string) func(map[string]any) {
	return func(p map[string]any) { p["action"], p["key"] = action, map[string]any{"id": 100} }
}

func awsCall(name, service string) func(map[string]any) {
	return func(r map[string]any) { r["eventName"], r["eventSource"] = name, service+".amazonaws.com" }
}

func asked(what map[string]any) func(map[string]any) {
	return func(r map[string]any) { r["requestParameters"] = what }
}

func answered(what map[string]any) func(map[string]any) {
	return func(r map[string]any) { r["responseElements"] = what }
}

func account(id string) func(map[string]any) {
	return func(r map[string]any) { r["recipientAccountId"] = id }
}

func noARN(r map[string]any) {
	u := r["userIdentity"].(map[string]any)
	u["principalArn"] = u["arn"]
	delete(u, "arn")
}

// kind makes a record's actor one AWS gives no ARN.
func kind(fields map[string]any) func(map[string]any) {
	return func(r map[string]any) { r["userIdentity"] = fields }
}

func signInFailed(r map[string]any) {
	r["eventName"], r["eventSource"], r["errorMessage"] = "ConsoleLogin", "signin.amazonaws.com", "Failed authentication"
	r["responseElements"] = map[string]any{"ConsoleLogin": "Failure"}
}

func again(action string, started time.Time) func(map[string]any) {
	return func(p map[string]any) {
		p["action"], p["workflow_run"] = action, map[string]any{"id": 77, "event": "workflow_dispatch", "run_attempt": 2,
			"run_started_at": started.Format(time.RFC3339), "actor": map[string]any{"login": "dana"},
			"triggering_actor": map[string]any{"login": "triage-bot"}}
	}
}

func app(id int, slug string) func(map[string]any) {
	return func(p map[string]any) {
		p["action"], p["check_run"] = "completed", map[string]any{"app": map[string]any{"id": id, "slug": slug}}
	}
}

const farAccount = "999900001111"

func (b *stopBench) entra(at time.Time, who string, code int) {
	b.tell("entra/signin", at, map[string]any{"id": fmt.Sprint(b.rng.Uint64()), "createdDateTime": at.UTC().Format(time.RFC3339),
		"userId": who, "appDisplayName": "Portal", "status": map[string]any{"errorCode": code}})
}

func (b *stopBench) okta(at time.Time, who, event, result, reason string) {
	b.tell("okta/system", at.Add(time.Minute), map[string]any{"uuid": fmt.Sprint(b.rng.Uint64()), "published": at.UTC().Format(time.RFC3339),
		"eventType": event, "displayMessage": event, "actor": map[string]any{"id": who, "alternateId": who},
		"outcome": map[string]any{"result": result, "reason": reason}})
}

func (b *stopBench) duo(at time.Time, who, result, reason string) {
	b.tell("duo/auth", at.Add(time.Minute), map[string]any{"txid": fmt.Sprint(b.rng.Uint64()), "isotimestamp": at.UTC().Format(time.RFC3339),
		"user": map[string]any{"key": who, "name": who}, "application": map[string]any{"name": "vpn"}, "result": result, "reason": reason})
}

func (b *stopBench) kube(at time.Time, who, verb, space string, code int) {
	b.tell("kubernetes/audit", at.Add(time.Second), map[string]any{"auditID": fmt.Sprint(b.rng.Uint64()),
		"requestReceivedTimestamp": at.UTC().Format(time.RFC3339Nano), "user": map[string]any{"username": who}, "verb": verb,
		"objectRef": map[string]any{"resource": "secrets", "namespace": space}, "responseStatus": map[string]any{"code": code}})
}

// every is everybody else at work in a system, from before the stop to now.
func (b *stopBench) every(f func(at time.Time)) {
	for at := b.revoked.Add(-3 * time.Hour); at.Before(b.now); at = at.Add(13 * time.Minute) {
		f(at)
	}
}

// plants makes the user make another user a key.
func (b *stopBench) plants(at time.Time) {
	b.aws(at, userARN, "AKIAONE", asked(map[string]any{"userName": "backup"}),
		opens("CreateAccessKey", map[string]any{"accessKey": map[string]any{"accessKeyId": "AKIAPLANTED"}}))
}

const (
	backupARN  = "arn:aws:iam::" + benchAccount + ":user/backup"
	deployARN  = "arn:aws:sts::" + benchAccount + ":assumed-role/deploy/s"
	benchKube  = "kubernetes:system:serviceaccount:a:bot"
	serviceKey = "ACCAEXAMPLE1"
)

func switchedFrom(arn string) func(map[string]any) {
	return func(r map[string]any) {
		r["eventName"], r["eventSource"] = "SwitchRole", "signin.amazonaws.com"
		r["responseElements"] = map[string]any{"SwitchRole": "Success"}
		r["additionalEventData"] = map[string]any{"SwitchFrom": arn}
	}
}

func (b *stopBench) busyEntra(until time.Time) {
	for at := b.revoked.Add(-3 * time.Hour); at.Before(until); at = at.Add(13 * time.Minute) {
		b.entra(at, "u-9", 0)
	}
}

func (b *stopBench) busyGitHub(until time.Time) {
	for at := b.revoked.Add(-3 * time.Hour); at.Before(until); at = at.Add(time.Duration(5+b.rng.IntN(15)) * time.Minute) {
		b.github(at, "issues", "somebody-else")
	}
}

// realKeys are key ids of the length AWS gives one: shorter, and this
// program would not take one for what it is.
var realKeys = regexp.MustCompile(`"(AKIA|ASIA)([A-Z0-9]+)"`)

func withRealKeys(t *testing.T, doc any) any {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	raw = realKeys.ReplaceAllFunc(raw, func(m []byte) []byte {
		return []byte(`"` + (strings.Trim(string(m), `"`) + strings.Repeat("Q", 20))[:20] + `"`)
	})
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// arrive stores what was told, in the order it came, some of it twice.
func (b *stopBench) arrive() {
	b.t.Helper()
	for _, dir := range []string{spoolDir(b.root), deadLetters(b.root).Dir} {
		if err := os.RemoveAll(dir); err != nil {
			b.t.Fatal(err)
		}
	}
	if err := deadLetters(b.root).Begin(b.now.AddDate(-1, 0, 0)); err != nil {
		b.t.Fatal(err)
	}
	for _, r := range b.log {
		r.Principal, r.Kind, r.Verified = "bench", audit.KindService, true
		if err := recordE(b.root, r); err != nil {
			b.t.Fatal(err)
		}
	}
	for name, docs := range b.docs {
		src, err := findSource(b.root, name)
		if err != nil {
			b.t.Fatal(err)
		}
		b.rng.Shuffle(len(docs), func(i, j int) { docs[i], docs[j] = docs[j], docs[i] })
		var evs []telemetry.Event
		missed := 0
		for _, d := range docs {
			doc := withRealKeys(b.t, d.doc)
			if b.filed {
				d.at = b.now
			}
			for range 1 + b.rng.IntN(5)/4 {
				var st collectStatus
				got, _ := mapRecords(src, []any{doc}, &st, nil, d.at)
				evs = append(evs, got...)
				missed += st.Missed
				if err := deadLetters(b.root).Add(name, st.refused, d.at); err != nil {
					b.t.Fatal(err)
				}
			}
		}
		act := "collect.run"
		if b.filed {
			act = "collect.file"
		}
		if err := recordE(b.root, audit.Record{Action: act, Resource: "/collect/" + name,
			Outcome: audit.Success, Principal: "bench", Kind: audit.KindService,
			Verified: true, Detail: map[string]string{"missed": fmt.Sprint(missed)}}); err != nil {
			b.t.Fatal(err)
		}
		appendAgentEvents(b.t, b.root, evs...)
	}
	appendAgentEvents(b.t, b.root, b.stored...)
	for _, of := range b.waiting {
		if err := os.MkdirAll(waitingDir(b.root), 0o700); err != nil {
			b.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(waitingDir(b.root), "gh"), []byte(of), 0o600); err != nil {
			b.t.Fatal(err)
		}
	}
}

const (
	yes    = proof.Proven
	no     = proof.Refuted
	unsure = proof.Inconclusive
	// unsigned is a refusal to sign at all, which claims nothing.
	unsigned = proof.Verdict("not signed")
)

// stop is one revocation whose truth is known, and what may be said of it.
type stop struct {
	name string
	who  []string
	want proof.Verdict
	tell func(*stopBench)
}

var stops = []stop{
	{"a user that stopped", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
	}},
	{"a role that stopped, under several sessions", []string{benchRole}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), role("run-1"), "ASIAONE")
		b.aws(b.revoked.Add(-2*time.Hour), role("run-2"), "ASIATWO")
	}},
	{"a user turned away ever since", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(time.Hour), userARN, "AKIAONE", failed("Client.UnauthorizedOperation"))
		b.aws(b.revoked.Add(2*time.Hour), userARN, "AKIAONE", failed("AccessDenied"))
	}},
	{"a bot that stopped", []string{benchBot}, yes, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage[bot]")
	}},
	{"AWS services at work beside it", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(time.Hour), "", "", func(r map[string]any) {
			r["userIdentity"] = map[string]any{"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}
		})
	}},
	{"a workflow that finished after its author was stopped", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Minute), "push", "triage-bot")
		b.github(b.revoked.Add(20*time.Minute), "workflow_run", "triage-bot", func(p map[string]any) {
			p["action"], p["workflow_run"] = "completed", map[string]any{"event": "push"}
		})
		b.github(b.revoked.Add(20*time.Minute), "check_suite", "triage-bot", func(p map[string]any) {
			p["action"], p["check_suite"] = "completed", map[string]any{}
		})
	}},
	{"one person of a shared sign-in role", []string{"aws:arn:aws:sts::" + benchAccount +
		":assumed-role/AWSReservedSSO_Dev_1a2b/dana@acme.example"}, yes, func(b *stopBench) {
		sso := "arn:aws:sts::" + benchAccount + ":assumed-role/AWSReservedSSO_Dev_1a2b/"
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), sso+"dana@acme.example", "ASIAONE")
		b.aws(b.revoked.Add(time.Hour), sso+"sam@acme.example", "ASIATWO")
	}},
	{"a session it opened that ended with it", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-2*time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")))
		b.aws(b.revoked.Add(-time.Hour), "arn:aws:sts::"+benchAccount+":assumed-role/deploy/s", "ASIADEPLOY")
	}},
	{"a deploy key it made, since deleted", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "deploy_key", "triage-bot", deployKey("created"))
		b.github(b.revoked.Add(time.Minute), "deploy_key", "dana", deployKey("deleted"))
	}},
	{"a delivery GitHub sent again", []string{benchBot}, yes, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.githubAs("same", b.revoked.Add(-time.Hour), "push", "triage[bot]")
		b.githubAs("same", b.revoked.Add(time.Hour), "push", "triage[bot]")
	}},

	{"a user that carried on", []string{benchUser}, no, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), userARN, "AKIATWO")
	}},
	{"a role back under another session", []string{benchRole}, no, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), role("run-1"), "ASIAONE")
		b.aws(b.revoked.Add(2*time.Hour), role("run-2"), "ASIATWO")
	}},
	{"a role named in another case", []string{"aws:arn:aws:iam::" + benchAccount + ":role/Triage"}, no, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), role("run-1"), "ASIAONE")
		b.aws(b.revoked.Add(2*time.Hour), role("run-2"), "ASIATWO")
	}},
	{"back a few minutes ago", []string{benchRole}, no, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), role("run-1"), "ASIAONE")
		b.aws(b.now.Add(-5*time.Minute), role("run-2"), "ASIATWO")
	}},
	{"calls that failed on a key that works", []string{benchRole}, no, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), role("run-1"), "ASIAONE")
		b.aws(b.revoked.Add(time.Hour), role("run-1"), "ASIAONE", failed("NoSuchBucketPolicy"))
	}},
	{"a session it opened, still going", []string{benchUser}, no, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")))
		b.aws(b.revoked.Add(2*time.Hour), "arn:aws:sts::"+benchAccount+":assumed-role/deploy/s", "ASIADEPLOY")
	}},
	{"a session a session opened", []string{benchUser}, no, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-2*time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened(benchAccount, "hop", "ASIAHOP")))
		b.aws(b.revoked.Add(-time.Hour), "arn:aws:sts::"+benchAccount+":assumed-role/hop/s", "ASIAHOP",
			opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")))
		b.aws(b.revoked.Add(2*time.Hour), "arn:aws:sts::"+benchAccount+":assumed-role/deploy/s", "ASIADEPLOY")
	}},
	{"a key it made for somebody else", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE",
			opens("CreateAccessKey", map[string]any{"accessKey": map[string]any{"accessKeyId": "AKIAPLANTED"}}))
		b.aws(b.revoked.Add(2*time.Hour), "arn:aws:iam::"+benchAccount+":user/backup", "AKIAPLANTED")
	}},
	{"a push whose commits claim to be older", []string{benchBot}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage[bot]")
		b.github(b.revoked.Add(2*time.Hour), "push", "triage[bot]", func(p map[string]any) {
			p["head_commit"] = map[string]any{"timestamp": b.revoked.Add(-2 * time.Hour).Format(time.RFC3339)}
		})
	}},
	{"a workflow it left on a timer", []string{"github:triage-bot"}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(2*time.Hour), "workflow_run", "triage-bot", func(p map[string]any) {
			p["action"], p["workflow_run"] = "requested", map[string]any{"event": "schedule"}
		})
	}},
	{"an app still writing checks on others' commits", []string{benchBot}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "issue_comment", "triage[bot]")
		b.github(b.revoked.Add(2*time.Hour), "check_run", "somebody-else", func(p map[string]any) {
			p["action"], p["check_run"] = "completed", map[string]any{"app": map[string]any{"slug": "triage"}}
		})
	}},
	{"a user renamed since", []string{benchUser}, no, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), "arn:aws:iam::"+benchAccount+":user/build-7", "AKIATWO", func(r map[string]any) {
			r["userIdentity"].(map[string]any)["principalId"] = principalID(userARN)
		})
	}},
	{"a login renamed since", []string{"github:triage-bot"}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(2*time.Hour), "push", "build-7", func(p map[string]any) {
			p["sender"].(map[string]any)["id"] = crc32.ChecksumIEEE([]byte("triage-bot"))
		})
	}},
	{"a key it made for somebody else three weeks ago", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-21*24*time.Hour), userARN, "AKIAONE",
			opens("CreateAccessKey", map[string]any{"accessKey": map[string]any{"accessKeyId": "AKIAPLANTED"}}))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), "arn:aws:iam::"+benchAccount+":user/backup", "AKIAPLANTED")
	}},

	{"a deploy key it left behind", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "deploy_key", "triage-bot", deployKey("created"))
	}},
	{"the log stopped arriving", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.revoked.Add(time.Hour))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
	}},
	{"the log stopped for two hours and came back", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		gap := b.revoked.Add(time.Hour)
		b.docs["aws/cloudtrail"] = slices.DeleteFunc(b.docs["aws/cloudtrail"], func(d told) bool {
			at, _ := time.Parse(time.RFC3339, d.doc.(map[string]any)["eventTime"].(string))
			return at.After(gap) && at.Before(gap.Add(125*time.Minute))
		})
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
	}},
	{"asked up to a time its log has not been read to", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now.Add(-time.Hour))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.args = []string{"--stretch", "6h", "--until", b.now.Add(-16 * time.Minute).Format(time.RFC3339)}
	}},
	{"its region silent, another busy", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", in("eu-west-1"))
	}},
	{"its organisation silent, another busy", []string{benchBot}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage[bot]", func(p map[string]any) {
			p["organization"] = map[string]any{"login": "Acme-Labs"}
		})
	}},
	{"a record that changed shape", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), userARN, "AKIAONE", func(r map[string]any) {
			u := r["userIdentity"].(map[string]any)
			u["principalArn"] = u["arn"]
			delete(u, "arn")
		})
	}},
	{"a changed record an AWS service passed on", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), userARN, "AKIAONE", func(r map[string]any) {
			u := r["userIdentity"].(map[string]any)
			u["principalArn"], u["invokedBy"] = u["arn"], "cloudformation.amazonaws.com"
			delete(u, "arn")
		})
	}},
	{"a changed record of a session it opened", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")))
		b.aws(b.revoked.Add(2*time.Hour), "arn:aws:sts::"+benchAccount+":assumed-role/deploy/s", "ASIADEPLOY", func(r map[string]any) {
			u := r["userIdentity"].(map[string]any)
			u["principalArn"] = u["arn"]
			delete(u, "arn")
		})
	}},
	{"a session opened with no key recorded", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", opens("AssumeRole", nil))
	}},
	{"a session in an account not collected", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened("999900001111", "deploy", "ASIAFAR")))
	}},
	{"refused only what it never could do", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(time.Hour), userARN, "AKIAONE", failed("AccessDenied"), func(r map[string]any) {
			r["eventName"], r["eventSource"] = "ListUsers", "iam.amazonaws.com"
		})
	}},
	{"a user that stopped, and pods signing in all day", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		for i := range 1100 {
			b.aws(b.revoked.Add(-time.Hour+time.Duration(i)*12*time.Second), "", "",
				opens("AssumeRoleWithWebIdentity", opened(benchAccount, "pods", fmt.Sprintf("ASIAPOD%d", i))),
				kind(map[string]any{"type": "WebIdentityUser", "userName": "system:serviceaccount:a:b",
					"principalId": "arn:aws:iam::" + benchAccount + ":oidc-provider/x:sts:system"}))
		}
	}},
	{"somebody failing to sign in under its name", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(time.Hour), userARN, "", signInFailed)
		b.aws(b.revoked.Add(2*time.Hour), userARN, "", signInFailed, kind(map[string]any{"type": "IAMUser",
			"principalId": principalID(userARN), "accountId": benchAccount, "accessKeyId": "", "userName": "triage"}))
	}},
	{"a sign-in recorded where nobody works", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(-26*time.Hour), userARN, "", awsCall("ConsoleLogin", "signin"), in("eu-north-1"),
			answered(map[string]any{"ConsoleLogin": "Success"}))
	}},
	{"refused something new after the period", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(3*time.Hour), userARN, "AKIAONE", failed("AccessDenied"), awsCall("ListUsers", "iam"))
		b.args = []string{"--until", b.revoked.Add(2 * time.Hour).Format(time.RFC3339)}
	}},
	{"a login it made for another user, who changed the password themselves", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		joiner := map[string]any{"userName": "newjoiner"}
		b.aws(b.revoked.Add(-10*24*time.Hour), userARN, "AKIAONE", opens("CreateLoginProfile", nil), asked(joiner))
		b.aws(b.revoked.Add(-9*24*time.Hour), "arn:aws:iam::"+benchAccount+":user/newjoiner", "", awsCall("ChangePassword", "iam"))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
	}},
	{"a refusal SNS spells its own way", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", awsCall("ListTopics", "sns"))
		b.aws(b.revoked.Add(time.Hour), userARN, "AKIAONE", awsCall("ListTopics", "sns"), failed("AuthorizationError"))
	}},
	{"a run started again before the stop, finishing after", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(20*time.Minute), "workflow_run", "triage-bot", again("completed", b.revoked.Add(-time.Minute)))
	}},
	{"a session into an account that was listening", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened(farAccount, "deploy", "ASIAFAR")))
		b.busy(b.now, account(farAccount))
	}},
	{"a person of another provider that stopped", []string{"entra:u-1"}, yes, func(b *stopBench) {
		b.busyEntra(b.now)
		b.entra(b.revoked.Add(-time.Hour), "u-1", 0)
		b.entra(b.revoked.Add(time.Hour), "u-1", 50057)
		b.entra(b.revoked.Add(2*time.Hour), "u-1", 50126)
	}},

	{"a run it started again after the stop", []string{"github:triage-bot"}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		at := b.revoked.Add(2 * time.Hour)
		b.github(at.Add(time.Second), "workflow_run", "triage-bot", again("in_progress", at))
		b.github(at.Add(time.Minute), "workflow_run", "triage-bot", again("completed", at))
	}},
	{"an app writing with a person's token", []string{benchBot}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "issue_comment", "triage[bot]")
		b.github(b.revoked.Add(2*time.Hour), "issue_comment", "dana", func(p map[string]any) {
			p["comment"] = map[string]any{"performed_via_github_app": map[string]any{"slug": "triage"}}
		})
	}},
	{"an app renamed since, still writing checks", []string{benchBot}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "check_run", "somebody-else", app(5, "triage"))
		b.github(b.revoked.Add(2*time.Hour), "check_run", "somebody-else", app(5, "build-7"))
	}},
	{"a push whose header was changed on the way", []string{"github:triage-bot"}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(2*time.Hour), "workflow_job", "triage-bot")
	}},
	{"a role another account names by its id alone", []string{benchRole}, no, func(b *stopBench) {
		b.busy(b.now)
		b.busy(b.now, account(farAccount))
		b.aws(b.revoked.Add(-time.Hour), role("run-1"), "ASIAONE")
		b.aws(b.revoked.Add(2*time.Hour), "", "", account(farAccount), kind(map[string]any{"type": "AWSAccount",
			"principalId": principalID(role("run-9")), "accountId": benchAccount}))
	}},

	{"a deploy key it made, deleted hours after the stop", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "deploy_key", "triage-bot", deployKey("created"))
		b.github(b.revoked.Add(3*time.Hour), "deploy_key", "dana", deployKey("deleted"))
	}},
	{"a deploy key it made, deleted after the period", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "deploy_key", "triage-bot", deployKey("created"))
		b.github(b.now.Add(-10*time.Minute), "deploy_key", "dana", deployKey("deleted"))
		b.args = []string{"--until", b.revoked.Add(2 * time.Hour).Format(time.RFC3339)}
	}},
	{"a role still given out, to a person", []string{benchRole}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), role("run-1"), "ASIAONE")
		b.aws(b.revoked.Add(2*time.Hour), otherARN, "AKIAOTHER", opens("AssumeRole", opened(benchAccount, "triage", "ASIANEW")))
	}},
	{"a role still given out, by an AWS service", []string{benchRole}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), role("run-1"), "ASIAONE")
		b.aws(b.revoked.Add(2*time.Hour), "", "", opens("AssumeRole", opened(benchAccount, "triage", "ASIANEW")),
			kind(map[string]any{"type": "AWSService", "invokedBy": "lambda.amazonaws.com"}))
	}},
	{"a session into an account heard once", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened(farAccount, "deploy", "ASIAFAR")))
		b.aws(b.revoked.Add(6*time.Minute), "arn:aws:iam::"+farAccount+":user/x", "AKIAX", account(farAccount))
	}},
	{"a session into an account of which one region went silent", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened(farAccount, "deploy", "ASIAFAR")))
		b.aws(b.revoked.Add(-30*time.Minute), "arn:aws:iam::"+farAccount+":user/x", "AKIAX", account(farAccount))
		b.busy(b.now, in("eu-west-1"), account(farAccount))
	}},
	{"root taken on in an account not collected", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Minute), userARN, "AKIAONE", asked(map[string]any{"targetPrincipal": farAccount}),
			opens("AssumeRoot", map[string]any{"credentials": map[string]any{"accessKeyId": "ASIAROOT"}}))
	}},
	{"refused by another service what this one allowed", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", awsCall("DescribeClusters", "eks"))
		b.aws(b.revoked.Add(time.Hour), userARN, "AKIAONE", awsCall("DescribeClusters", "redshift"), failed("AccessDenied"))
	}},
	{"refused a bucket it never had, allowed another", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		mine, payroll := asked(map[string]any{"bucketName": "mine"}), asked(map[string]any{"bucketName": "payroll"})
		b.aws(b.revoked.Add(-2*time.Hour), userARN, "AKIAONE", awsCall("GetObject", "s3"), mine)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", awsCall("GetObject", "s3"), payroll, failed("AccessDenied"))
		b.aws(b.revoked.Add(time.Hour), userARN, "AKIAONE", awsCall("GetObject", "s3"), payroll, failed("AccessDenied"))
	}},
	{"refused before the stop what it was once allowed", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-3*time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", failed("AccessDenied"))
		b.aws(b.revoked.Add(time.Hour), userARN, "AKIAONE", failed("AccessDenied"))
	}},
	{"moved to another region in the grace, silent since", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Minute), userARN, "AKIAONE", in("eu-west-1"))
	}},
	{"a second name seen only in the grace, its system silent since", []string{benchUser, "github:triage-bot"}, unsure,
		func(b *stopBench) {
			b.busy(b.now)
			b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
			b.github(b.revoked.Add(2*time.Minute), "push", "triage-bot")
		}},
	{"a file that ends long before it was imported", []string{benchUser}, unsure, func(b *stopBench) {
		b.filed = true
		b.busy(b.now.Add(-110 * time.Minute))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.now.Add(-111*time.Minute), otherARN, "AKIAOTHER")
	}},
	{"another user's password reset", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", awsCall("UpdateLoginProfile", "iam"), asked(map[string]any{"userName": "backup"}))
	}},
	{"a service's own credential made for another user", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", awsCall("CreateServiceSpecificCredential", "iam"),
			asked(map[string]any{"userName": "backup", "serviceName": "bedrock.amazonaws.com"}))
	}},
	{"its repository's own webhook silent, another's busy", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.hookOn = "repository"
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot", func(p map[string]any) {
			p["repository"] = map[string]any{"full_name": "Acme/payments", "owner": map[string]any{"login": "Acme"}}
		})
	}},
	{"its organisation's audit log silent, another's busy", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		rec := func(at time.Time, who, org string) {
			b.tell("github/audit", at, map[string]any{"@timestamp": at.UnixMilli(), "actor": who, "action": "git.push",
				"org": org, "repo": org + "/x", "_document_id": fmt.Sprint(b.rng.Uint64())})
		}
		for at := b.revoked.Add(-3 * time.Hour); at.Before(b.now); at = at.Add(11 * time.Minute) {
			rec(at, "somebody-else", "Acme")
		}
		rec(b.revoked.Add(-time.Hour), "triage-bot", "Acme-Labs")
	}},
	{"a record with an empty name", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), userARN, "AKIAONE", func(r map[string]any) { r["userIdentity"].(map[string]any)["arn"] = "" })
	}},
	{"a password that still works, stopped at the second factor", []string{"entra:u-1"}, unsure, func(b *stopBench) {
		b.busyEntra(b.now)
		b.entra(b.revoked.Add(-time.Hour), "u-1", 0)
		b.entra(b.revoked.Add(2*time.Hour), "u-1", 50076)
	}},
	{"a push GitHub could only deliver after the stop", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(2*time.Hour), "push", "triage-bot", func(p map[string]any) {
			p["repository"].(map[string]any)["pushed_at"] = b.revoked.Add(-2 * time.Hour).Unix()
		})
	}},
	{"a webhook gone, an old message of it sent over and over", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.revoked.Add(10 * time.Minute))
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		for at := b.revoked.Add(20 * time.Minute); at.Before(b.now); at = at.Add(25 * time.Minute) {
			b.github(at, "issues", "somebody-else", func(p map[string]any) { p["n"] = 1 })
		}
	}},
	{"its own old push sent again under another delivery's name", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot", func(p map[string]any) { p["n"] = 1 })
		b.github(b.revoked.Add(2*time.Hour), "push", "triage-bot", func(p map[string]any) { p["n"] = 1 })
	}},
	{"a proof that ends just before it acted again", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), userARN, "AKIAONE")
		b.args = []string{"--until", b.revoked.Add(2*time.Hour - time.Minute).Format(time.RFC3339)}
	}},
	{"a key it made for somebody else ten weeks ago", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-70*24*time.Hour), userARN, "AKIAONE",
			opens("CreateAccessKey", map[string]any{"accessKey": map[string]any{"accessKeyId": "AKIAPLANTED"}}))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), "arn:aws:iam::"+benchAccount+":user/backup", "AKIAPLANTED")
	}},
	{"refused in a region what another let it do", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.busy(b.now, in("ap-south-1"))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", awsCall("DescribeInstances", "ec2"))
		b.aws(b.revoked.Add(time.Hour), userARN, "AKIAONE", awsCall("DescribeInstances", "ec2"), in("ap-south-1"), failed("Client.UnauthorizedOperation"))
	}},
	{"refused in a namespace what another let it do", []string{benchKube}, unsure, func(b *stopBench) {
		b.every(func(at time.Time) { b.kube(at, "admin", "get", "a", 200) })
		b.kube(b.revoked.Add(-time.Hour), benchKube[11:], "list", "a", 200)
		b.kube(b.revoked.Add(2*time.Hour), benchKube[11:], "list", "kube-system", 403)
	}},
	{"a service account turned away from what it did before", []string{benchKube}, yes, func(b *stopBench) {
		b.every(func(at time.Time) { b.kube(at, "admin", "get", "a", 200) })
		b.kube(b.revoked.Add(-time.Hour), benchKube[11:], "list", "a", 200)
		b.kube(b.revoked.Add(2*time.Hour), benchKube[11:], "list", "a", 403)
		b.kube(b.revoked.Add(3*time.Hour), benchKube[11:], "list", "b", 401)
	}},
	{"a key it made for somebody else, refused and so working", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.plants(b.revoked.Add(-time.Hour))
		b.aws(b.revoked.Add(2*time.Hour), backupARN, "AKIAPLANTED", awsCall("ListUsers", "iam"), failed("AccessDenied"))
	}},
	{"a key it made for somebody else, turned off", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.plants(b.revoked.Add(-time.Hour))
		b.aws(b.revoked.Add(2*time.Hour), backupARN, "AKIAPLANTED", failed("InvalidClientTokenId"))
	}},
	{"a key it made for somebody else, used minutes ago", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.plants(b.revoked.Add(-time.Hour))
		b.aws(b.now.Add(-5*time.Minute), backupARN, "AKIAPLANTED")
	}},
	{"an old key of another user it turned on again", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", awsCall("UpdateAccessKey", "iam"),
			asked(map[string]any{"userName": "backup", "accessKeyId": "AKIAOLD", "status": "Active"}))
		b.aws(b.revoked.Add(2*time.Hour), backupARN, "AKIAOLD")
	}},
	{"an old key of another user it turned off", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", awsCall("UpdateAccessKey", "iam"),
			asked(map[string]any{"userName": "backup", "accessKeyId": "AKIAOLD", "status": "Inactive"}))
	}},
	{"a role given out again minutes ago", []string{benchRole}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), role("run-1"), "ASIAONE")
		b.aws(b.now.Add(-5*time.Minute), otherARN, "AKIAOTHER", opens("AssumeRole", opened(benchAccount, "triage", "ASIANEW")))
	}},
	{"refused something new minutes ago", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.now.Add(-5*time.Minute), userARN, "AKIAONE", awsCall("ListUsers", "iam"), failed("AccessDenied"))
	}},
	{"a second name seen only turned away, its system silent since", []string{benchUser, "entra:u-1"}, unsigned, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.entra(b.revoked.Add(6*time.Minute), "u-1", 50057)
	}},
	{"its second factor refused at Okta", []string{"okta:00u1"}, unsure, func(b *stopBench) {
		b.every(func(at time.Time) { b.okta(at, "00u9", "user.session.start", "SUCCESS", "") })
		b.okta(b.revoked.Add(-time.Hour), "00u1", "user.session.start", "SUCCESS", "")
		b.okta(b.revoked.Add(2*time.Hour), "00u1", "user.authentication.auth_via_mfa", "FAILURE", "INVALID_CREDENTIALS")
	}},
	{"somebody typing its name at Okta", []string{"okta:00u1"}, yes, func(b *stopBench) {
		b.every(func(at time.Time) { b.okta(at, "00u9", "user.session.start", "SUCCESS", "") })
		b.okta(b.revoked.Add(-time.Hour), "00u1", "user.session.start", "SUCCESS", "")
		b.okta(b.revoked.Add(2*time.Hour), "00u1", "user.session.start", "FAILURE", "INVALID_CREDENTIALS")
	}},
	{"nobody answering its second factor at Duo", []string{"duo:DU1"}, unsure, func(b *stopBench) {
		b.every(func(at time.Time) { b.duo(at, "DU9", "success", "user_approved") })
		b.duo(b.revoked.Add(-time.Hour), "DU1", "success", "user_approved")
		b.duo(b.revoked.Add(2*time.Hour), "DU1", "denied", "no_response")
	}},
	{"a login it made, whose password it changed as that user", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-20*time.Hour), userARN, "AKIAONE", opens("CreateLoginProfile", nil), asked(map[string]any{"userName": "backup"}))
		b.aws(b.revoked.Add(-19*time.Hour), backupARN, "", awsCall("ChangePassword", "iam"))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), backupARN, "ASIACONSOLE")
	}},
	{"a password it set, reset an hour before the stop", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-2*time.Hour), userARN, "AKIAONE", awsCall("UpdateLoginProfile", "iam"), asked(map[string]any{"userName": "backup"}))
		b.aws(b.revoked.Add(-time.Hour), otherARN, "AKIAOTHER", awsCall("UpdateLoginProfile", "iam"), asked(map[string]any{"userName": "backup"}))
	}},
	{"a password it set, reset the day before the stop", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-26*time.Hour), userARN, "AKIAONE", awsCall("UpdateLoginProfile", "iam"), asked(map[string]any{"userName": "backup"}))
		b.aws(b.revoked.Add(-25*time.Hour), otherARN, "AKIAOTHER", awsCall("UpdateLoginProfile", "iam"), asked(map[string]any{"userName": "backup"}))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
	}},
	{"a service's own credential it made, since deleted", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-10*24*time.Hour), userARN, "AKIAONE", awsCall("CreateServiceSpecificCredential", "iam"),
			asked(map[string]any{"userName": "backup", "serviceName": "bedrock.amazonaws.com"}),
			answered(map[string]any{"serviceSpecificCredential": map[string]any{"serviceSpecificCredentialId": serviceKey}}))
		b.aws(b.revoked.Add(-9*24*time.Hour), otherARN, "AKIAOTHER", awsCall("DeleteServiceSpecificCredential", "iam"),
			asked(map[string]any{"userName": "backup", "serviceSpecificCredentialId": serviceKey}))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
	}},
	{"two of a service's credentials, one of them deleted", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		for _, id := range []string{serviceKey, "ACCAEXAMPLE2"} {
			b.aws(b.revoked.Add(-10*24*time.Hour), userARN, "AKIAONE", awsCall("CreateServiceSpecificCredential", "iam"),
				asked(map[string]any{"userName": "backup", "serviceName": "bedrock.amazonaws.com"}),
				answered(map[string]any{"serviceSpecificCredential": map[string]any{"serviceSpecificCredentialId": id}}))
		}
		b.aws(b.revoked.Add(-9*24*time.Hour), otherARN, "AKIAOTHER", awsCall("DeleteServiceSpecificCredential", "iam"),
			asked(map[string]any{"userName": "backup", "serviceSpecificCredentialId": serviceKey}))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
	}},
	{"a session it opened, taken to the console under another key", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")))
		b.aws(b.revoked.Add(2*time.Hour), deployARN, "ASIACONSOLE")
	}},
	{"a session of the same name that somebody else opened", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")))
		b.aws(b.revoked.Add(time.Hour), otherARN, "AKIAOTHER", opens("AssumeRole", opened(benchAccount, "deploy", "ASIATHEIRS")))
		b.aws(b.revoked.Add(2*time.Hour), deployARN, "ASIATHEIRS")
	}},
	{"a role it switched to in the console before the stop", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(-50*time.Minute), deployARN, "", switchedFrom(userARN))
		b.aws(b.revoked.Add(2*time.Hour), deployARN, "ASIACONSOLE")
	}},
	{"a role it switched to in the console after the stop", []string{benchUser}, no, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), deployARN, "", switchedFrom(userARN))
	}},
	{"a sign-in to the console in the grace, its region silent since", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(3*time.Minute), userARN, "", awsCall("ConsoleLogin", "signin"), in("eu-west-1"), answered(map[string]any{"ConsoleLogin": "Success"}))
	}},
	{"a session a key it had made opened, in an account not collected", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.plants(b.revoked.Add(-time.Hour))
		b.aws(b.revoked.Add(-50*time.Minute), backupARN, "AKIAPLANTED", opens("AssumeRole", opened(farAccount, "deploy", "ASIAFAR")))
	}},
	{"a job started again and nothing says by whom", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(2*time.Hour), "workflow_job", "triage-bot", func(p map[string]any) {
			p["action"], p["workflow_job"] = "queued", map[string]any{"run_id": 77, "run_attempt": 2}
		})
	}},
	{"a job somebody else started again", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		at := b.revoked.Add(2 * time.Hour)
		b.github(at, "workflow_job", "triage-bot", func(p map[string]any) {
			p["action"], p["workflow_job"] = "queued", map[string]any{"run_id": 77, "run_attempt": 2}
		})
		b.github(at.Add(time.Minute), "workflow_run", "dana", again("completed", at), func(p map[string]any) {
			p["workflow_run"].(map[string]any)["triggering_actor"] = map[string]any{"login": "dana"}
		})
	}},
	{"a user that stopped, and people of Identity Center at work", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		for i := range 550 {
			at := b.revoked.Add(6*time.Minute + time.Duration(i)*24*time.Second)
			b.aws(at, "", "", awsCall("GetRoleCredentials", "sso"), kind(map[string]any{"type": "IdentityCenterUser", "accountId": benchAccount,
				"onBehalfOf": map[string]any{"userId": "544894e8-80c1-707f-60e3-3ba6510dfac1"}, "credentialId": "k"}))
			b.aws(at, "", "", awsCall("Authenticate", "sso"), kind(map[string]any{"type": "Unknown", "accountId": benchAccount, "userName": "sam"}))
		}
	}},
	{"a record nobody could read three weeks into a month", []string{benchUser}, yes, func(b *stopBench) {
		b.revoked = b.now.AddDate(0, 0, -20)
		for at := b.revoked.Add(-3 * time.Hour); at.Before(b.now); at = at.Add(50 * time.Minute) {
			b.aws(at, otherARN, "AKIAOTHER")
		}
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(24*time.Hour), otherARN, "AKIAOTHER", noARN)
		b.aws(b.now.Add(-time.Hour), otherARN, "AKIAOTHER", noARN)
	}},
	{"deliveries taken and lost, of a feed since removed", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.log = []audit.Record{{Action: "inbound.dropped", Resource: "/feeds/gone", Outcome: audit.Failure,
			Detail: map[string]string{"source": githubSource, "records": "3", "why": "its store failed for 1h"}}}
	}},
	{"deliveries 0.2.1 took and lost, of a feed since removed", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.log = []audit.Record{{Action: "inbound.dropped", Resource: "/feeds/gone", Outcome: audit.Failure,
			Detail: map[string]string{"feed": "gone", "records": "3", "why": "its store failed for 1h"}}}
	}},
	{"a lost signal that somebody's session was ended", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.log = []audit.Record{{Action: "inbound.dropped", Resource: "/feeds/signals", Outcome: audit.Failure,
			Detail: map[string]string{"source": feedSource(inbound.Feed{Name: "signals", Kind: inbound.SSF}), "records": "1", "why": "x"}}}
	}},
	{"a read that may have missed records", []string{"okta:00u1"}, unsure, func(b *stopBench) {
		b.every(func(at time.Time) { b.okta(at, "00u9", "user.session.start", "SUCCESS", "") })
		b.okta(b.revoked.Add(-time.Hour), "00u1", "user.session.start", "SUCCESS", "")
		b.log = []audit.Record{{Action: "collect.run", Resource: "/collect/okta/system", Outcome: audit.Success,
			Detail: map[string]string{"gap": "every record returned was new"}}}
	}},
	{"a read cut short and a whole one after it", []string{"okta:00u1"}, yes, func(b *stopBench) {
		b.every(func(at time.Time) { b.okta(at, "00u9", "user.session.start", "SUCCESS", "") })
		b.okta(b.revoked.Add(-time.Hour), "00u1", "user.session.start", "SUCCESS", "")
		b.log = []audit.Record{{Action: "collect.run", Resource: "/collect/okta/system", Outcome: audit.Success,
			Detail: map[string]string{"cut": "the read stopped at a limit"}}}
	}},
	{"nobody had seen it", []string{benchUser}, unsure, func(b *stopBench) { b.busy(b.now) }},
	{"one of two names never seen", []string{benchUser, "aws:arn:aws:iam::" + benchAccount + ":user/triage-old"}, unsigned,
		func(b *stopBench) {
			b.busy(b.now)
			b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		}},
}

func TestStopBench(t *testing.T) {
	root := reconcileSite(t)
	key, pub := signingFiles(t)
	all := slices.Concat(stops, stopsByOthers)
	for seed := range uint64(3) {
		// Each order apart, so that they can be run at once.
		t.Run(fmt.Sprintf("order %d", seed+1), func(t *testing.T) {
			at := filepath.Join(t.TempDir(), "proof.json")
			right, falseYes, cannotTell := 0, 0, 0
			for _, c := range all {
				now := time.Now().UTC().Truncate(time.Second)
				b := &stopBench{t: t, root: root, rng: rand.New(rand.NewPCG(seed, 7)), now: now,
					docs: map[string][]told{}}
				b.revoked = now.Add(-4*time.Hour - time.Duration(b.rng.IntN(50))*time.Minute)
				c.tell(b)
				if len(b.log)+len(b.waiting) > 0 {
					// The log is not to be read by the next case.
					b.root = reconcileSite(t)
				}
				b.arrive()
				_ = os.Remove(at)
				args := []string{"revocation", "--key", key, "--public-key", pub, "--out", at,
					"--at", b.revoked.Format(time.RFC3339)}
				for _, id := range c.who {
					args = append(args, "--identity", id)
				}
				err := cmdProof(b.root, append(args, b.args...))
				got, why := unsigned, fmt.Sprint(err)
				if _, serr := os.Stat(at); serr == nil {
					st := readStatement(t, at, pub)
					got = st.Predicate.Verdict
					why = st.Predicate.Checks[1].Detail + " / " + st.Predicate.Checks[2].Detail
				}
				switch {
				case got == c.want:
					right++
				case got == yes:
					falseYes++
					t.Errorf("SAID IT STOPPED: %s: %s", c.name, why)
				default:
					t.Errorf("%s: %s, want %s: %s", c.name, got, c.want, why)
				}
				if got == unsure {
					cannotTell++
				}
			}
			t.Logf("%d stops, %d answered right, %d wrongly said to have stopped, %d not to be told",
				len(all), right, falseYes, cannotTell)
		})
	}
}
