// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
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
	rec, err := inbound.GitHubRecord(h, body, at)
	if err != nil {
		b.t.Fatal(err)
	}
	b.tell(githubSource, at, rec)
}

func deployKey(action string) func(map[string]any) {
	return func(p map[string]any) { p["action"], p["key"] = action, map[string]any{"id": 100} }
}

func (b *stopBench) busyGitHub(until time.Time) {
	for at := b.revoked.Add(-3 * time.Hour); at.Before(until); at = at.Add(time.Duration(5+b.rng.IntN(15)) * time.Minute) {
		b.github(at, "issues", "somebody-else")
	}
}

// arrive stores what was told, in the order it came, some of it twice.
func (b *stopBench) arrive() {
	b.t.Helper()
	if err := os.RemoveAll(spoolDir(b.root)); err != nil {
		b.t.Fatal(err)
	}
	for name, docs := range b.docs {
		src, err := findSource(b.root, name)
		if err != nil {
			b.t.Fatal(err)
		}
		b.rng.Shuffle(len(docs), func(i, j int) { docs[i], docs[j] = docs[j], docs[i] })
		var evs []telemetry.Event
		var st collectStatus
		for _, d := range docs {
			for range 1 + b.rng.IntN(5)/4 {
				got, _ := mapRecords(src, []any{d.doc}, &st, nil, d.at)
				evs = append(evs, got...)
			}
		}
		if err := recordE(b.root, audit.Record{Action: "collect.file", Resource: "/collect/" + name,
			Outcome: audit.Success, Principal: "bench", Kind: audit.KindService,
			Verified: true, Detail: map[string]string{"missed": fmt.Sprint(st.Missed)}}); err != nil {
			b.t.Fatal(err)
		}
		appendAgentEvents(b.t, b.root, evs...)
	}
}

const (
	yes    = proof.Proven
	no     = proof.Refuted
	unsure = proof.Inconclusive
	// unsigned is a refusal to sign at all, which claims nothing.
	unsigned = proof.Verdict("not signed")
)

var stops = []struct {
	name string
	who  []string
	want proof.Verdict
	tell func(*stopBench)
}{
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
		b.github(b.revoked.Add(20*time.Minute), "check_suite", "triage-bot", func(p map[string]any) { p["action"] = "completed" })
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
	{"a key it made for somebody else", []string{benchUser}, no, func(b *stopBench) {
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
	{"a key it made for somebody else three weeks ago", []string{benchUser}, no, func(b *stopBench) {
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
	at := filepath.Join(t.TempDir(), "proof.json")
	runs, right, falseYes, cannotTell := 0, 0, 0, 0
	for _, c := range stops {
		for seed := range uint64(3) {
			now := time.Now().UTC().Truncate(time.Second)
			b := &stopBench{t: t, root: root, rng: rand.New(rand.NewPCG(seed, 7)), now: now,
				docs: map[string][]told{}}
			b.revoked = now.Add(-4*time.Hour - time.Duration(b.rng.IntN(50))*time.Minute)
			c.tell(b)
			b.arrive()
			_ = os.Remove(at)
			args := []string{"revocation", "--key", key, "--public-key", pub, "--out", at,
				"--at", b.revoked.Format(time.RFC3339)}
			for _, id := range c.who {
				args = append(args, "--identity", id)
			}
			args = append(args, b.args...)
			err := cmdProof(root, args)
			got, why := unsigned, fmt.Sprint(err)
			if _, serr := os.Stat(at); serr == nil {
				st := readStatement(t, at, pub)
				got = st.Predicate.Verdict
				why = st.Predicate.Checks[1].Detail + " / " + st.Predicate.Checks[2].Detail
			}
			runs++
			switch {
			case got == c.want:
				right++
			case got == yes:
				falseYes++
				t.Errorf("SAID IT STOPPED: %s (run %d): %s", c.name, seed, why)
			default:
				t.Errorf("%s (run %d): %s, want %s: %s", c.name, seed, got, c.want, why)
			}
			if got == unsure {
				cannotTell++
			}
		}
	}
	t.Logf("%d stops, %d answered right, %d wrongly said to have stopped, %d not to be told",
		runs, right, falseYes, cannotTell)
}
