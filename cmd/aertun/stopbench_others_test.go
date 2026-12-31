// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/inbound"
	"github.com/aertun/aertun/internal/telemetry"
)

// More of the bench: what an identity left working under other names, and
// records that came late, broken or in part.

const (
	adminARN   = "arn:aws:sts::" + benchAccount + ":assumed-role/admin/x"
	consoleKey = "ASIACONSOLE"
	personGUID = "544894e8-80c1-707f-60e3-3ba6510dfac1"
	personRole = "arn:aws:sts::" + benchAccount + ":assumed-role/AWSReservedSSO_Dev_1a2b/dana@acme.example"
)

func forBackup(change ...any) func(map[string]any) {
	in := map[string]any{"userName": "backup"}
	for i := 0; i+1 < len(change); i += 2 {
		in[change[i].(string)] = change[i+1]
	}
	return asked(in)
}

func madeKey(id string) func(map[string]any) {
	return opens("CreateAccessKey", map[string]any{"accessKey": map[string]any{"accessKeyId": id}})
}

// switches is the user at work, and then as deploy in the console.
func (b *stopBench) switches() {
	b.busy(b.now)
	b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
	b.aws(b.revoked.Add(-50*time.Minute), deployARN, "", switchedFrom(userARN))
}

func (b *stopBench) person(at time.Time, name string) {
	b.aws(at, "", "", awsCall(name, "sso"), kind(map[string]any{"type": "IdentityCenterUser", "accountId": benchAccount,
		"onBehalfOf": map[string]any{"userId": personGUID}, "credentialId": "k"}))
}

// loggedIn says whose log a Google Cloud record is in.
func loggedIn(where string) func(map[string]any) {
	return func(r map[string]any) { r["logName"] = where + "/logs/cloudaudit.googleapis.com%2Factivity" }
}

func (b *stopBench) azure(at time.Time, who, subscription string) {
	b.tell("azure/activity", at.Add(5*time.Minute), map[string]any{"eventTimestamp": at.UTC().Format(time.RFC3339), "caller": who,
		"eventDataId": fmt.Sprint(b.rng.Uint64()), "resourceId": "/subscriptions/" + subscription + "/resourceGroups/a", "subscriptionId": subscription,
		"operationName": map[string]any{"localizedValue": "Update", "value": "write"}, "status": map[string]any{"value": "Succeeded"}})
}

func (b *stopBench) gcp(at time.Time, who, method, resource string, answer map[string]any, change ...func(map[string]any)) {
	r := map[string]any{"insertId": fmt.Sprint(b.rng.Uint64()), "timestamp": at.UTC().Format(time.RFC3339),
		"protoPayload": map[string]any{"methodName": method, "serviceName": "iam.googleapis.com", "resourceName": resource,
			"authenticationInfo": map[string]any{"principalEmail": who}, "response": answer}}
	for _, c := range change {
		c(r)
	}
	b.tell("gcp/audit", at.Add(time.Minute), r)
}

func (b *stopBench) busyGCP() {
	b.every(func(at time.Time) { b.gcp(at, "o@acme.example", "storage.buckets.list", "projects/p", nil) })
	b.gcp(b.revoked.Add(-2*time.Hour), "dana@acme.example", "storage.buckets.list", "projects/p", nil)
}

// kubeDoc is one record of a request, at one stage of it.
func (b *stopBench) kubeDoc(at time.Time, who, verb string, object map[string]any, more map[string]any) {
	r := map[string]any{"auditID": fmt.Sprint(b.rng.Uint64()), "stage": "ResponseComplete",
		"requestReceivedTimestamp": at.UTC().Format(time.RFC3339Nano), "user": map[string]any{"username": who},
		"verb": verb, "objectRef": object, "responseStatus": map[string]any{"code": 201}}
	for k, v := range more {
		if r[k] = v; v == nil {
			delete(r, k)
		}
	}
	b.tell("kubernetes/audit", at.Add(time.Second), r)
}

func (b *stopBench) auditLog(at time.Time, who, action string, change map[string]any) {
	r := map[string]any{"@timestamp": at.UnixMilli(), "actor": who, "action": action, "org": "Acme", "repo": "Acme/shop",
		"_document_id": fmt.Sprint(b.rng.Uint64())}
	for k, v := range change {
		if r[k] = v; v == nil {
			delete(r, k)
		}
	}
	b.tell("github/audit", at, r)
}

func (b *stopBench) busyAuditLog() {
	b.every(func(at time.Time) { b.auditLog(at, "somebody-else", "git.push", nil) })
	b.auditLog(b.revoked.Add(-2*time.Hour), "triage-bot", "git.push", nil)
}

// late says when the last record told arrived.
func (b *stopBench) late(source string, at time.Time) {
	b.docs[source][len(b.docs[source])-1].at = at
}

// old is a record as 0.2.1 kept it: no lasting id, no key, nothing asked.
func (b *stopBench) old(at time.Time, arn, name string) {
	b.stored = append(b.stored, telemetry.Event{Time: at, Received: at.Add(time.Minute), Source: "aws/cloudtrail",
		Class: telemetry.ClassAPIActivity, Activity: 1, Severity: telemetry.SeverityLow, Disposition: telemetry.DispositionAllowed,
		Actor: telemetry.ID{Issuer: "aws", Value: arn}, Target: telemetry.ID{Issuer: "aws", Value: "s3.amazonaws.com"}, Message: name,
		Raw: map[string]string{"awsRegion": "us-east-1", "recipientAccountId": benchAccount, "eventName": name}})
}

// signal is another system's word that somebody's session began.
func (b *stopBench) signal(at time.Time, who string) {
	b.stored = append(b.stored, telemetry.Event{Time: at, Received: at,
		Source: feedSourceName(inbound.Feed{Name: "signals", Kind: inbound.SSF}), Class: telemetry.ClassAuthentication, Activity: 1,
		Severity: telemetry.SeverityLow, Disposition: telemetry.DispositionAllowed, Actor: telemetry.ID{Issuer: "okta", Value: who},
		Message: "session-established", Raw: map[string]string{"type": "session-established"}})
}

func run(action, trigger string, started time.Time) func(map[string]any) {
	return func(p map[string]any) {
		p["action"], p["workflow_run"] = action, map[string]any{"id": 91, "event": trigger, "run_attempt": 1,
			"run_started_at": started.UTC().Format(time.RFC3339), "actor": map[string]any{"login": "triage-bot"},
			"triggering_actor": map[string]any{"login": "triage-bot"}}
	}
}

// byActions is a deployment a run made, in the name of whoever asked for it.
func byActions(p map[string]any) {
	p["deployment"] = map[string]any{"performed_via_github_app": map[string]any{"slug": "github-actions"}}
}

var stopsByOthers = []stop{
	// A refusal shows a stop holding only for whoever had been let do it.
	{"a session refused what only its opener could do", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(-50*time.Minute), userARN, "AKIAONE", opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")))
		b.aws(b.revoked.Add(2*time.Hour), deployARN, "ASIADEPLOY", failed("AccessDenied"))
	}},
	{"a session refused what it had been let do", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-50*time.Minute), userARN, "AKIAONE", opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")))
		b.aws(b.revoked.Add(-40*time.Minute), deployARN, "ASIADEPLOY")
		b.aws(b.revoked.Add(2*time.Hour), deployARN, "ASIADEPLOY", failed("AccessDenied"))
	}},
	{"a session of a role refused what another could do", []string{benchRole}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), role("run-1"), "ASIAONE")
		b.aws(b.revoked.Add(-50*time.Minute), role("run-2"), "ASIATWO", awsCall("ListQueues", "sqs"))
		b.aws(b.revoked.Add(2*time.Hour), role("run-2"), "ASIATWO", failed("AccessDenied"))
	}},
	{"a person refused in the console what they could do there", []string{"aws:" + personRole}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), personRole, "ASIAONE")
		b.aws(b.revoked.Add(2*time.Hour), personRole, "ASIATWO", failed("AccessDenied"))
	}},

	// What was opened from the console is its doing too.
	{"a key it made from a role it had switched to", []string{benchUser}, unsure, func(b *stopBench) {
		b.switches()
		b.aws(b.revoked.Add(-40*time.Minute), deployARN, consoleKey, forBackup(), madeKey("AKIAPLANTED"))
		b.aws(b.revoked.Add(2*time.Hour), backupARN, "AKIAPLANTED")
	}},
	{"a password it set from a role it had switched to", []string{benchUser}, unsure, func(b *stopBench) {
		b.switches()
		b.aws(b.revoked.Add(-40*time.Minute), deployARN, consoleKey, awsCall("CreateLoginProfile", "iam"), forBackup())
	}},
	{"another role it took on from one it had switched to", []string{benchUser}, unsure, func(b *stopBench) {
		b.switches()
		b.aws(b.revoked.Add(-40*time.Minute), deployARN, consoleKey, opens("AssumeRole", map[string]any{
			"credentials": map[string]any{"accessKeyId": "ASIAHOP"}, "assumedRoleUser": map[string]any{"arn": adminARN}}))
		b.aws(b.revoked.Add(2*time.Hour), adminARN, "ASIAHOP")
	}},
	{"a second role it switched to from the first", []string{benchUser}, unsure, func(b *stopBench) {
		b.switches()
		b.aws(b.revoked.Add(-40*time.Minute), adminARN, "", switchedFrom(deployARN))
		b.aws(b.revoked.Add(2*time.Hour), adminARN, "ASIACONSOLE2")
	}},
	{"a key made in a session it had taken to the console", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")))
		b.aws(b.revoked.Add(-40*time.Minute), deployARN, consoleKey, forBackup(), madeKey("AKIAPLANTED"))
		b.aws(b.revoked.Add(2*time.Hour), backupARN, "AKIAPLANTED")
	}},

	// What was opened with a password it had set outlives the password.
	{"a key made with a password it had set, the password long gone", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-30*time.Hour), userARN, "AKIAONE", awsCall("UpdateLoginProfile", "iam"), forBackup())
		b.aws(b.revoked.Add(-29*time.Hour), backupARN, consoleKey, forBackup(), madeKey("AKIASECOND"))
		b.aws(b.revoked.Add(-28*time.Hour), otherARN, "AKIAOTHER", awsCall("DeleteLoginProfile", "iam"), forBackup())
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), backupARN, "AKIASECOND")
	}},
	{"a role taken on with a password it had set, by a user since deleted", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-3*time.Hour), userARN, "AKIAONE", awsCall("UpdateLoginProfile", "iam"), forBackup())
		b.aws(b.revoked.Add(-time.Hour), backupARN, consoleKey, opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")))
		b.aws(b.revoked.Add(-30*time.Minute), otherARN, "AKIAOTHER", awsCall("DeleteUser", "iam"), forBackup())
		b.aws(b.revoked.Add(2*time.Hour), deployARN, "ASIADEPLOY")
	}},
	{"a key that user made with a key of their own", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-30*time.Hour), userARN, "AKIAONE", awsCall("UpdateLoginProfile", "iam"), forBackup())
		b.aws(b.revoked.Add(-29*time.Hour), backupARN, "AKIABACKUP", forBackup(), madeKey("AKIASECOND"))
		b.aws(b.revoked.Add(-28*time.Hour), otherARN, "AKIAOTHER", awsCall("DeleteLoginProfile", "iam"), forBackup())
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Hour), backupARN, "AKIASECOND")
	}},
	{"a service's credential it made, turned off and on again since", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-50*time.Hour), userARN, "AKIAONE", awsCall("CreateServiceSpecificCredential", "iam"), forBackup(),
			answered(map[string]any{"serviceSpecificCredential": map[string]any{"serviceSpecificCredentialId": serviceKey}}))
		b.aws(b.revoked.Add(-40*time.Hour), otherARN, "AKIAOTHER", awsCall("UpdateServiceSpecificCredential", "iam"),
			forBackup("serviceSpecificCredentialId", serviceKey, "status", "Inactive"))
		b.aws(b.revoked.Add(time.Hour), otherARN, "AKIAOTHER", awsCall("UpdateServiceSpecificCredential", "iam"),
			forBackup("serviceSpecificCredentialId", serviceKey, "status", "Active"))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
	}},

	// A person of IAM Identity Center works as a role with their name on it.
	{"a person who had been given a role's credentials", []string{"aws:" + personGUID}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.person(b.revoked.Add(-time.Hour), "GetRoleCredentials")
		b.aws(b.revoked.Add(2*time.Hour), personRole, "ASIAONE")
	}},
	{"a person who had opened a role in the console", []string{"aws:" + personGUID}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.person(b.revoked.Add(-time.Hour), "Federate")
	}},
	{"a person whose last role had ended before", []string{"aws:" + personGUID}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.person(b.revoked.Add(-14*time.Hour), "GetRoleCredentials")
		b.person(b.revoked.Add(-time.Hour), "ListAccounts")
	}},

	// The record of the opening itself was unreadable.
	{"a key it made in a record nobody could read", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(-50*time.Minute), userARN, "AKIAONE", forBackup(), madeKey("AKIAPLANTED"), noARN)
		b.aws(b.revoked.Add(2*time.Hour), backupARN, "AKIAPLANTED")
	}},
	{"a session it opened in a record nobody could read", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(-50*time.Minute), userARN, "AKIAONE", opens("AssumeRole", opened(benchAccount, "deploy", "ASIADEPLOY")), noARN)
		b.aws(b.revoked.Add(2*time.Hour), deployARN, "ASIADEPLOY")
	}},
	{"something else it did in a record nobody could read, before the stop", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(-50*time.Minute), userARN, "AKIAONE", noARN)
	}},

	// Where what it had opened was at work has to have been listening.
	{"a key it made at work elsewhere, that region silent since", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.plants(b.revoked.Add(-time.Hour))
		b.aws(b.revoked.Add(-30*time.Minute), backupARN, "AKIAPLANTED", in("eu-west-1"))
	}},
	{"a role it had switched to at work elsewhere, that region silent since", []string{benchUser}, unsure, func(b *stopBench) {
		b.switches()
		b.aws(b.revoked.Add(-30*time.Minute), deployARN, consoleKey, in("eu-west-1"))
	}},
	{"refused something new elsewhere in the grace, that region silent since", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(2*time.Minute), userARN, "AKIAONE", in("eu-west-1"), failed("AccessDenied"))
	}},
	{"at work again, stored while the clock here ran ahead", []string{benchUser}, no, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		again := b.aws(b.revoked.Add(2*time.Hour), userARN, "AKIAONE")
		told := b.docs["aws/cloudtrail"]
		b.docs["aws/cloudtrail"] = told[:len(told)-1]
		b.tell("aws/cloudtrail", b.now.Add(3*time.Hour), again)
	}},
	{"a backlog still coming in", []string{benchUser}, unsure, func(b *stopBench) {
		b.revoked = b.now.Add(-150 * time.Minute)
		b.busy(b.revoked.Add(70 * time.Minute))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(74*time.Minute), otherARN, "AKIAOTHER")
		b.late("aws/cloudtrail", b.now.Add(-time.Minute))
	}},
	{"a role of another account, named only in what was asked", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE", asked(map[string]any{"roleArn": "arn:aws:iam::" + farAccount + ":role/deploy"}),
			opens("AssumeRole", map[string]any{"credentials": map[string]any{"accessKeyId": "ASIAFAR"}}))
	}},
	{"a log running an hour and more behind", []string{benchUser}, unsure, func(b *stopBench) {
		b.revoked = b.now.Add(-139 * time.Minute)
		b.busy(b.revoked.Add(9 * time.Minute))
		b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		b.aws(b.revoked.Add(10*time.Minute), otherARN, "AKIAOTHER")
		b.late("aws/cloudtrail", b.now.Add(-time.Minute))
	}},

	// Records an earlier version stored say less.
	{"a role somebody switched to, in a record of 0.2.1", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.old(b.revoked.Add(-time.Hour), userARN, "ListBuckets")
		b.old(b.revoked.Add(-50*time.Minute), deployARN, "SwitchRole")
		b.aws(b.revoked.Add(2*time.Hour), deployARN, consoleKey)
	}},
	{"a user renamed since, known only from records of 0.2.1", []string{benchUser}, unsure, func(b *stopBench) {
		b.busy(b.now)
		b.old(b.revoked.Add(-time.Hour), userARN, "ListBuckets")
		b.aws(b.revoked.Add(time.Hour), otherARN, "AKIAOTHER", awsCall("UpdateUser", "iam"),
			asked(map[string]any{"userName": "triage", "newUserName": "zed"}))
		b.aws(b.revoked.Add(2*time.Hour), "arn:aws:iam::"+benchAccount+":user/zed", "AKIAONE", func(r map[string]any) {
			r["userIdentity"].(map[string]any)["principalId"] = principalID(userARN)
		})
	}},
	{"a user known only from records of 0.2.1", []string{benchUser}, yes, func(b *stopBench) {
		b.busy(b.now)
		b.old(b.revoked.Add(-time.Hour), userARN, "ListBuckets")
	}},

	// GitHub, by its messages.
	{"a run it began after the stop, of which only the end arrived", []string{"github:triage-bot"}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(130*time.Minute), "workflow_run", "triage-bot", run("completed", "push", b.revoked.Add(119*time.Minute)))
	}},
	{"a run it began before the stop, ending after", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-2*time.Minute), "push", "triage-bot")
		for i, action := range []string{"requested", "in_progress", "completed"} {
			b.github(b.revoked.Add(time.Duration(i*12-1)*time.Minute), "workflow_run", "triage-bot", run(action, "push", b.revoked.Add(-time.Minute)))
		}
	}},
	{"deployments by a run it began before the stop", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		for i, event := range []string{"deployment_review", "deployment", "deployment_status"} {
			b.github(b.revoked.Add(time.Duration(20+i)*time.Minute), event, "triage-bot", run("requested", "push", b.revoked.Add(-time.Minute)),
				byActions, func(p map[string]any) { p["reviewers"], p["deployment_status"] = []any{}, map[string]any{} })
		}
	}},
	{"a run it began after the stop, of which only a deployment arrived", []string{"github:triage-bot"}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(130*time.Minute), "deployment", "triage-bot", run("created", "push", b.revoked.Add(119*time.Minute)),
			byActions)
	}},
	{"a deployment's status it set by hand after the stop, of somebody else's run", []string{"github:triage-bot"}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(2*time.Hour), "deployment_status", "triage-bot", run("created", "push", b.revoked.Add(-time.Minute)), byActions,
			func(p map[string]any) {
				p["deployment_status"] = map[string]any{}
				of := p["workflow_run"].(map[string]any)
				of["actor"], of["triggering_actor"] = map[string]any{"login": "dana"}, map[string]any{"login": "dana"}
			})
	}},
	{"a run set off by the end of one it began before the stop", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-2*time.Minute), "push", "triage-bot")
		b.github(b.revoked.Add(20*time.Minute), "workflow_run", "triage-bot", run("requested", "workflow_run", b.revoked.Add(20*time.Minute)))
	}},
	{"a comment from before the stop, delivered hours after", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(2*time.Hour), "issue_comment", "triage-bot", func(p map[string]any) {
			p["comment"] = map[string]any{"created_at": b.revoked.Add(-10 * time.Minute).UTC().Format(time.RFC3339)}
		})
	}},
	{"a comment made after the stop", []string{"github:triage-bot"}, no, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.github(b.revoked.Add(2*time.Hour), "issue_comment", "triage-bot", func(p map[string]any) {
			p["comment"] = map[string]any{"created_at": b.revoked.Add(2 * time.Hour).UTC().Format(time.RFC3339)}
		})
	}},
	{"seen only in a job somebody started again before the stop", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "workflow_job", "triage-bot", func(p map[string]any) {
			p["action"], p["workflow_job"] = "queued", map[string]any{"run_id": 77, "run_attempt": 2}
		})
	}},
	{"a server killed with a delivery in hand", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.waiting = []string{githubSource}
	}},
	{"a server killed with another system's delivery in hand", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyGitHub(b.now)
		b.github(b.revoked.Add(-time.Hour), "push", "triage-bot")
		b.waiting = []string{"okta/system"}
	}},

	// GitHub, by its audit log.
	{"a deploy key in the audit log alone", []string{"github:triage-bot"}, unsure, func(b *stopBench) {
		b.busyAuditLog()
		b.auditLog(b.revoked.Add(-time.Hour), "triage-bot", "public_key.create", map[string]any{"fingerprint": "SHA256:one", "user": "triage-bot"})
	}},
	{"a deploy key in the audit log, since deleted", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyAuditLog()
		b.auditLog(b.revoked.Add(-time.Hour), "triage-bot", "public_key.create", map[string]any{"fingerprint": "SHA256:one", "user": "triage-bot"})
		b.auditLog(b.revoked.Add(time.Minute), "dana", "public_key.delete", map[string]any{"fingerprint": "SHA256:one"})
	}},
	{"a key of its own in the audit log", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyAuditLog()
		b.auditLog(b.revoked.Add(-time.Hour), "triage-bot", "public_key.create",
			map[string]any{"fingerprint": "SHA256:own", "user": "triage-bot", "repo": nil})
	}},
	{"a run ending after the stop, in the audit log", []string{"github:triage-bot"}, yes, func(b *stopBench) {
		b.busyAuditLog()
		b.auditLog(b.revoked.Add(20*time.Minute), "triage-bot", "workflows.completed_workflow_run",
			map[string]any{"started_at": b.revoked.Add(-time.Minute).UTC().Format(time.RFC3339), "run_attempt": 1})
	}},
	{"a run it began after the stop, in the audit log", []string{"github:triage-bot"}, no, func(b *stopBench) {
		b.busyAuditLog()
		b.auditLog(b.revoked.Add(3*time.Hour), "triage-bot", "workflows.completed_workflow_run",
			map[string]any{"started_at": b.revoked.Add(2 * time.Hour).UTC().Format(time.RFC3339), "run_attempt": 1})
	}},
	{"a login renamed since, in the audit log", []string{"github:triage-bot"}, no, func(b *stopBench) {
		b.busyAuditLog()
		b.auditLog(b.revoked.Add(-time.Hour), "triage-bot", "git.push", map[string]any{"actor_id": 4242424})
		b.auditLog(b.revoked.Add(2*time.Hour), "build-7", "git.push", map[string]any{"actor_id": 4242424})
	}},

	// A project, or a subscription, keeps a log of its own.
	{"the project it worked in silent, another busy", []string{"gcp:dana@acme.example"}, unsure, func(b *stopBench) {
		b.every(func(at time.Time) {
			b.gcp(at, "o@acme.example", "storage.buckets.list", "projects/busy", nil, loggedIn("projects/busy"))
			if at.Before(b.revoked) {
				b.gcp(at, "o@acme.example", "storage.buckets.list", "projects/prod", nil, loggedIn("projects/prod"))
			}
		})
		b.gcp(b.revoked.Add(-time.Hour), "dana@acme.example", "storage.buckets.list", "projects/prod", nil, loggedIn("projects/prod"))
	}},
	{"the project it worked in heard, another silent", []string{"gcp:dana@acme.example"}, yes, func(b *stopBench) {
		b.every(func(at time.Time) {
			b.gcp(at, "o@acme.example", "storage.buckets.list", "projects/prod", nil, loggedIn("example.com:prod"))
			if at.Before(b.revoked) {
				b.gcp(at, "o@acme.example", "storage.buckets.list", "projects/quiet", nil, loggedIn("projects/quiet"))
			}
		})
		b.gcp(b.revoked.Add(-time.Hour), "dana@acme.example", "storage.buckets.list", "projects/prod", nil, loggedIn("example.com:prod"))
	}},
	{"the subscription it worked in silent, another busy", []string{"azure:dana@acme.example"}, unsure, func(b *stopBench) {
		b.every(func(at time.Time) {
			b.azure(at, "o@acme.example", "11111111-1111-1111-1111-111111111111")
			if at.Before(b.revoked) {
				b.azure(at, "o@acme.example", "22222222-2222-2222-2222-222222222222")
			}
		})
		b.azure(b.revoked.Add(-time.Hour), "dana@acme.example", "22222222-2222-2222-2222-222222222222")
	}},
	{"an address in another case, Google Cloud", []string{"gcp:dana@acme.example"}, no, func(b *stopBench) {
		b.busyGCP()
		b.gcp(b.revoked.Add(2*time.Hour), "Dana@Acme.example", "storage.buckets.list", "projects/p", nil)
	}},
	{"an address in another case, Azure", []string{"azure:Dana@acme.example"}, no, func(b *stopBench) {
		b.every(func(at time.Time) { b.azure(at, "o@acme.example", "11111111-1111-1111-1111-111111111111") })
		b.azure(b.revoked.Add(-time.Hour), "dana@acme.example", "11111111-1111-1111-1111-111111111111")
		b.azure(b.revoked.Add(2*time.Hour), "DANA@acme.example", "11111111-1111-1111-1111-111111111111")
	}},

	// Google Cloud and Kubernetes hand out credentials in others' names.
	{"a service account's key it made", []string{"gcp:dana@acme.example"}, unsure, func(b *stopBench) {
		b.busyGCP()
		b.gcp(b.revoked.Add(-time.Hour), "dana@acme.example", "google.iam.admin.v1.CreateServiceAccountKey",
			"projects/-/serviceAccounts/117", map[string]any{"name": "projects/p/serviceAccounts/a@p.iam.gserviceaccount.com/keys/k1"})
	}},
	{"a service account's key it made, since deleted", []string{"gcp:dana@acme.example"}, yes, func(b *stopBench) {
		b.busyGCP()
		b.gcp(b.revoked.Add(-time.Hour), "dana@acme.example", "google.iam.admin.v1.CreateServiceAccountKey",
			"projects/-/serviceAccounts/117", map[string]any{"name": "projects/p/serviceAccounts/a@p.iam.gserviceaccount.com/keys/k1"})
		b.gcp(b.revoked.Add(time.Minute), "o@acme.example", "google.iam.admin.v1.DeleteServiceAccountKey",
			"projects/-/serviceAccounts/a@p.iam.gserviceaccount.com/keys/k1", nil)
	}},
	{"a token it was given for a service account an hour before", []string{"gcp:dana@acme.example"}, unsure, func(b *stopBench) {
		b.busyGCP()
		b.gcp(b.revoked.Add(-time.Hour), "dana@acme.example", "GenerateAccessToken", "projects/-/serviceAccounts/117", nil)
	}},
	{"a token it was given for a service account the day before", []string{"gcp:dana@acme.example"}, yes, func(b *stopBench) {
		b.busyGCP()
		b.gcp(b.revoked.Add(-26*time.Hour), "dana@acme.example", "GenerateAccessToken", "projects/-/serviceAccounts/117", nil)
	}},
	{"a service account's token it was given", []string{"kubernetes:dana"}, unsure, func(b *stopBench) {
		b.every(func(at time.Time) { b.kube(at, "admin", "get", "a", 200) })
		b.kubeDoc(b.revoked.Add(-time.Hour), "dana", "create", map[string]any{"resource": "serviceaccounts", "subresource": "token",
			"namespace": "a", "name": "bot"}, nil)
	}},
	{"a service account's token it was given, the account since deleted", []string{"kubernetes:dana"}, yes, func(b *stopBench) {
		b.every(func(at time.Time) { b.kube(at, "admin", "get", "a", 200) })
		b.kubeDoc(b.revoked.Add(-time.Hour), "dana", "create", map[string]any{"resource": "serviceaccounts", "subresource": "token",
			"namespace": "a", "name": "bot"}, nil)
		b.kubeDoc(b.revoked.Add(time.Minute), "admin", "delete", map[string]any{"resource": "serviceaccounts", "namespace": "a", "name": "bot"},
			map[string]any{"responseStatus": map[string]any{"code": 200}})
	}},
	{"a service account it made, and no token for it", []string{"kubernetes:dana"}, yes, func(b *stopBench) {
		b.every(func(at time.Time) { b.kube(at, "admin", "get", "a", 200) })
		b.kubeDoc(b.revoked.Add(-time.Hour), "dana", "create", map[string]any{"resource": "serviceaccounts", "namespace": "a", "name": "bot"}, nil)
	}},
	{"a request whose answer was not recorded", []string{benchKube}, unsure, func(b *stopBench) {
		b.every(func(at time.Time) { b.kube(at, "admin", "get", "a", 200) })
		b.kube(b.revoked.Add(-time.Hour), benchKube[11:], "list", "a", 200)
		b.kubeDoc(b.revoked.Add(2*time.Hour), benchKube[11:], "list", map[string]any{"resource": "secrets", "namespace": "a"},
			map[string]any{"stage": "RequestReceived", "responseStatus": nil})
	}},
	{"a request recorded as it came in and as it was refused", []string{benchKube}, yes, func(b *stopBench) {
		b.every(func(at time.Time) { b.kube(at, "admin", "get", "a", 200) })
		b.kube(b.revoked.Add(-time.Hour), benchKube[11:], "list", "a", 200)
		at, object := b.revoked.Add(2*time.Hour), map[string]any{"resource": "secrets", "namespace": "a"}
		b.kubeDoc(at, benchKube[11:], "list", object, map[string]any{"auditID": "one", "stage": "RequestReceived", "responseStatus": nil})
		b.kubeDoc(at, benchKube[11:], "list", object, map[string]any{"auditID": "one", "responseStatus": map[string]any{"code": 403}})
	}},

	// Other systems.
	{"somebody typing its name at Okta, and being asked for more", []string{"okta:00u1"}, unsure, func(b *stopBench) {
		b.every(func(at time.Time) { b.okta(at, "00u9", "user.session.start", "SUCCESS", "") })
		b.okta(b.revoked.Add(-time.Hour), "00u1", "user.session.start", "SUCCESS", "")
		b.okta(b.revoked.Add(2*time.Hour), "00u1", "policy.evaluate_sign_on", "CHALLENGE", "")
	}},
	{"a lost signal of the stream that had seen it sign in", []string{"okta:00u1"}, unsure, func(b *stopBench) {
		b.every(func(at time.Time) { b.signal(at, "00u9") })
		b.signal(b.revoked.Add(-time.Hour), "00u1")
		b.log = []audit.Record{{Action: "inbound.dropped", Resource: "/feeds/signals", Outcome: audit.Failure,
			Detail: map[string]string{"source": feedSource(inbound.Feed{Name: "signals", Kind: inbound.SSF}), "records": "1", "why": "x"}}}
	}},
	{"a stream of signals that had seen it sign in, and not since", []string{"okta:00u1"}, yes, func(b *stopBench) {
		b.every(func(at time.Time) { b.signal(at, "00u9") })
		b.signal(b.revoked.Add(-time.Hour), "00u1")
	}},
	{"a signal that it signed in since", []string{"okta:00u1"}, no, func(b *stopBench) {
		b.every(func(at time.Time) { b.signal(at, "00u9") })
		b.signal(b.revoked.Add(-time.Hour), "00u1")
		b.signal(b.revoked.Add(2*time.Hour), "00u1")
	}},
}

// A proof says how far back what was opened was looked for, and only where it
// was: for an identity of AWS, over the time whose records are here.
func TestAProofSaysOnlyWhatWasLookedFor(t *testing.T) {
	key, pub := signingFiles(t)
	for name, c := range map[string]struct {
		who, says string
		tell      func(*stopBench)
	}{
		"a user of AWS": {benchUser, "in an AWS session it opened since", func(b *stopBench) {
			b.busy(b.now)
			b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
		}},
		"a user of AWS, of whom a read before missed some records": {benchUser, "under another name", func(b *stopBench) {
			b.busy(b.now)
			b.aws(b.revoked.Add(-time.Hour), userARN, "AKIAONE")
			for i := range 1100 {
				b.aws(b.revoked.Add(-time.Hour-time.Duration(i)*time.Second), otherARN, "AKIAOTHER", noARN)
			}
		}},
		"somebody of Okta": {"okta:00u1", "under another name", func(b *stopBench) {
			b.every(func(at time.Time) { b.okta(at, "00u9", "user.session.start", "SUCCESS", "") })
			b.okta(b.revoked.Add(-time.Hour), "00u1", "user.session.start", "SUCCESS", "")
		}},
	} {
		now := time.Now().UTC().Truncate(time.Second)
		b := &stopBench{t: t, root: reconcileSite(t), rng: rand.New(rand.NewPCG(1, 7)), now: now, revoked: now.Add(-4 * time.Hour),
			docs: map[string][]told{}}
		c.tell(b)
		b.arrive()
		at := filepath.Join(t.TempDir(), "proof.json")
		err := cmdProof(b.root, []string{"revocation", "--key", key, "--public-key", pub, "--out", at,
			"--at", b.revoked.Format(time.RFC3339), "--identity", c.who})
		if st := readStatement(t, at, pub); err != nil || st.Predicate.Verdict != yes || !strings.Contains(st.Predicate.Checks[1].Detail, c.says) {
			t.Errorf("%s: %v %s: %s", name, err, st.Predicate.Verdict, st.Predicate.Checks[1].Detail)
		}
	}
}
