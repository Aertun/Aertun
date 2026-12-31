// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package source

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aertun/aertun/internal/telemetry"
)

// Known is the mapping for each platform most estates already have.
//
// These are the documented shapes of each API's records, and a deployment
// verifies them against its own tenant rather than trusting this list: a
// vendor adds fields freely and moves them occasionally, and the whole
// design of this package is that the second case is caught rather than
// absorbed. Run a shape check against a real page before turning one on.
//
// What is worth carrying here regardless of drift is the part that is not
// guesswork: which OCSF class each stream is, which field is the identity
// and therefore what a join hangs off, and how far behind each source runs.
func Known() []Source {
	return []Source{
		// Cloud control planes: who did what to the infrastructure.
		cloudTrail(), azureActivity(), gcpAudit(),
		// Identity: who signed in, and whether it worked.
		entraSignIn(), workspaceLogin(), oktaSystem(), duoAuth(),
		// Endpoint and device: what is running, and on whose machine.
		crowdstrikeDetections(), jamfEvents(),
		// The software supply chain and what runs from it.
		githubAudit(), githubWebhook(), kubernetesAudit(),
		// Network and the edge.
		cloudflareFirewall(),
		// The applications the business actually keeps its data in.
		salesforceLogin(), slackAudit(), snowflakeLogins(),
		// A contract's own events, which are its audit log.
		evmLogs(),
		// On-premise, where there is no API and a line of text arrives.
		linuxAuditd(),
		// The AI stack: agents observed as telemetry, and the two audit
		// trails every startup's model usage runs through.
		otelGenAI(), openaiAudit(), anthropicAudit(),
		// The model gateway agents call through, which knows whose key
		// each call came on.
		litellmRequests(),
		// The open-source SIEM and XDR many already run, whose alerts are
		// brought here to be kept, sealed and measured.
		wazuhAlerts(),
	}
}

// openSession is what a log of sign-ins leaves out.
const openSession = "what is done in a session that was already open, or, as it is kept here, which of several tenants a record is from"

// cloudTrail is AWS's API audit trail.
func cloudTrail() Source {
	return Source{
		Issuer: "aws", Tool: "AWS CloudTrail", Stream: "cloudtrail",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		Time: "eventTime", Layout: time.RFC3339,
		// The ARN rather than the user name: a name is reused across
		// accounts and an ARN is not, and workforce joins on what is
		// unique.
		Actor: "userIdentity.arn",
		// AWS's own services act for themselves without an ARN.
		Service: "userIdentity.invokedBy", Principal: "userIdentity.principalId",
		// A pod's web identity, a person's SAML sign-in, a caller from
		// another account and a person of IAM Identity Center have no ARN
		// here.
		Elsewhere: &Elsewhere{Kind: "userIdentity.type",
			Kinds: []string{"WebIdentityUser", "SAMLUser", "AWSAccount",
				"IdentityCenterUser", "BuilderIdUser", "Directory", "Unknown"},
			Actors: []string{"userIdentity.principalId", "userIdentity.onBehalfOf.userId",
				"userIdentity.userName", "userIdentity.accountId"}},
		Target:  "eventSource",
		Message: "eventName",
		// CloudTrail reports failure by the presence of an error code
		// rather than by a status field: neither list is set, so any
		// value at all means it did not work and an absent one means it
		// did.
		Outcome: "errorCode",
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP:        "sourceIPAddress",
			telemetry.ObservableUserAgent: "userAgent",
		},
		Require: []string{"eventTime", "eventName", "userIdentity.arn"},
		Keep: []string{"eventName", "eventSource", "awsRegion",
			"errorCode", "recipientAccountId", "userIdentity.type",
			"readOnly",
			// Which key acted, and which key or session a call made: an
			// identity that is stopped goes on in the sessions it opened,
			// and only the key's id joins the two. An id is not a secret.
			"userIdentity.accessKeyId as key_id",
			"userIdentity.principalId as user_id",
			"responseElements.credentials.accessKeyId as made_session",
			"responseElements.accessKey.accessKeyId as made_key",
			"responseElements.assumedRoleUser.arn as made_role",
			// Whose credential a call made, and in which account.
			"requestParameters.userName as made_for",
			"requestParameters.targetPrincipal as made_in",
			"requestParameters.roleArn as asked_role",
			// A session is taken to the console under its own name with
			// another key, and a person switching role there is named by the
			// role and only here by themselves.
			"responseElements.federatedUser.arn as made_federated",
			"additionalEventData.SwitchFrom as switched_from",
			// Which key or credential a call turned on, off or deleted.
			"requestParameters.accessKeyId as named_key",
			"requestParameters.status as set_status",
			"responseElements.serviceSpecificCredential.serviceSpecificCredentialId as made_service_id",
			"requestParameters.serviceSpecificCredentialId as named_service_id",
			"responseElements.sSHPublicKey.sSHPublicKeyId as made_ssh_id",
			"requestParameters.sSHPublicKeyId as named_ssh_id",
			"responseElements.certificate.certificateId as made_cert_id",
			"requestParameters.certificateId as named_cert_id",
			// A failed console sign-in has no error code: this says so.
			"responseElements.ConsoleLogin as signin"},
		// A refusal shows a stop holding only when the very same was
		// allowed before.
		Digests: []string{"requestParameters as request"},
		// Delivery is documented as typically within about fifteen
		// minutes of an API call, and batches rather than streams.
		Lateness: 15 * time.Minute,
		LeavesOut: "acts on the data itself, such as reading an object, unless the trail records data " +
			"events, what is typed in a shell it had opened, or that a program left running under another " +
			"role is its doing",
	}
}

// entraSignIn is Microsoft Entra's sign-in log.
func entraSignIn() Source {
	return Source{
		Issuer: "entra", Tool: "Microsoft Entra ID", Stream: "signin",
		Class: telemetry.ClassAuthentication, Activity: 1,
		Time: "createdDateTime", Layout: time.RFC3339,
		// The object id, not the user principal name: a principal name
		// changes when somebody marries and the object id does not.
		Actor:   "userId",
		Person:  "userPrincipalName",
		Target:  "appDisplayName",
		Device:  "deviceDetail.deviceId",
		Message: "appDisplayName",
		// Zero is success in this log and the failure codes number in the
		// hundreds, so the success value is the one worth naming.
		Outcome: "status.errorCode", Succeeded: []string{"0"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP: "ipAddress",
		},
		Require: []string{"createdDateTime", "userId", "status.errorCode"},
		Keep: []string{"userPrincipalName", "appDisplayName",
			"clientAppUsed", "conditionalAccessStatus",
			"riskLevelDuringSignIn", "location.countryOrRegion",
			"status.errorCode", "status.failureReason"},
		Lateness:  10 * time.Minute,
		LeavesOut: openSession,
	}
}

// workspaceLogin is Google Workspace's login audit.
func workspaceLogin() Source {
	return Source{
		Issuer: "workspace", Tool: "Google Workspace", Stream: "login",
		Class: telemetry.ClassAuthentication, Activity: 1,
		From: "events.name",
		Activities: map[string]uint8{
			"login_success": 1, "login_failure": 1, "logout": 2,
		},
		Time: "id.time", Layout: time.RFC3339,
		// The profile id rather than the email, for the same reason as
		// Entra: an address is reassigned and a profile id is not.
		Actor:   "actor.profileId",
		Person:  "actor.email",
		Message: "events.name",
		Outcome: "events.name",
		Failed:  []string{"login_failure"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP:    "ipAddress",
			telemetry.ObservableEmail: "actor.email",
		},
		Require: []string{"id.time", "actor.profileId", "events.name"},
		Keep: []string{"actor.email", "id.applicationName", "events.name",
			"events.type"},
		Lateness:  30 * time.Minute,
		LeavesOut: openSession,
	}
}

// oktaSystem is Okta's system log.
func oktaSystem() Source {
	return Source{
		Issuer: "okta", Tool: "Okta", Stream: "system",
		Class: telemetry.ClassAuthentication, Activity: 1,
		Time: "published", Layout: time.RFC3339,
		Actor: "actor.id", Target: "target.id",
		Person:  "actor.alternateId",
		Message: "displayMessage",
		Outcome: "outcome.result", Failed: []string{"FAILURE", "DENY"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP:        "client.ipAddress",
			telemetry.ObservableUserAgent: "client.userAgent.rawUserAgent",
			telemetry.ObservableEmail:     "actor.alternateId",
		},
		Require: []string{"published", "actor.id", "eventType",
			"outcome.result"},
		Keep: []string{"eventType", "outcome.result", "outcome.reason",
			"actor.alternateId", "securityContext.isProxy",
			"client.geographicalContext.country"},
		Lateness:  5 * time.Minute,
		LeavesOut: openSession,
	}
}

// azureActivity is the Azure resource activity log.
func azureActivity() Source {
	return Source{
		Issuer: "azure", Tool: "Microsoft Azure", Stream: "activity",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		Time: "eventTimestamp", Layout: time.RFC3339,
		Actor:   "caller",
		Target:  "resourceId",
		Message: "operationName.localizedValue",
		Outcome: "status.value",
		Failed:  []string{"Failed", "Failure"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP: "httpRequest.clientIpAddress",
		},
		Require: []string{"eventTimestamp", "caller", "resourceId",
			"status.value"},
		Keep: []string{"operationName.value as operation", "status.value as status", "level",
			"resourceGroupName", "subscriptionId", "category.value as category"},
		Lateness: 20 * time.Minute,
		LeavesOut: "reads, acts on the data itself, or what was done with a key of a resource or with a " +
			"managed identity it could use",
	}
}

// Find looks a source up by issuer and stream.
func Find(issuer, stream string) (Source, bool) {
	for _, s := range Known() {
		if strings.EqualFold(s.Issuer, issuer) &&
			strings.EqualFold(s.Stream, stream) {
			return s, true
		}
	}
	return Source{}, false
}

// Issuers is every namespace the built-in sources write identifiers under.
//
// The list internal/workforce needs to know it can join across, and the
// list to check when adding a source: a new mapping that spells an existing
// issuer differently breaks every join with no error.
func Issuers() []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range Known() {
		if !seen[s.Issuer] {
			seen[s.Issuer] = true
			out = append(out, s.Issuer)
		}
	}
	sort.Strings(out)
	return out
}

// Slowest is the largest declared lateness across a set of sources.
//
// What a correlation over several of them has to wait for. A window closed
// on the fastest source's watermark is a window that never sees the slowest
// one, which is internal/correlate's failure arriving through the back door.
func Slowest(in []Source) (Source, time.Duration) {
	var worst Source
	var at time.Duration
	for _, s := range in {
		if s.Lateness > at {
			worst, at = s, s.Lateness
		}
	}
	return worst, at
}

// Advice says what a correlation across these sources has to wait for.
func Advice(in []Source) string {
	worst, at := Slowest(in)
	if at == 0 {
		return ""
	}
	return fmt.Sprintf(
		"a correlation across these has to wait %s, which is %s/%s — the "+
			"slowest of them. Closing on anything less is a window that "+
			"never sees it", plainly(at), worst.Issuer, worst.Stream)
}

// gcpAudit is Google Cloud's audit log.
func gcpAudit() Source {
	return Source{
		Issuer: "gcp", Tool: "Google Cloud", Stream: "audit",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		Time: "timestamp", Layout: time.RFC3339,
		Actor:   "protoPayload.authenticationInfo.principalEmail",
		Target:  "protoPayload.resourceName",
		Message: "protoPayload.methodName",
		// A status with no code is success: Google omits the field
		// entirely on the ordinary path rather than writing a zero.
		Outcome: "protoPayload.status.code",
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP: "protoPayload.requestMetadata.callerIp",
			telemetry.ObservableUserAgent: "protoPayload.requestMetadata." +
				"callerSuppliedUserAgent",
		},
		Require: []string{"timestamp", "protoPayload.methodName",
			"protoPayload.authenticationInfo.principalEmail"},
		Keep: []string{"protoPayload.methodName",
			"protoPayload.serviceName", "protoPayload.status.message",
			"resource.type", "severity", "logName",
			// Which key a call made, as the call that deletes it names it.
			"protoPayload.response.name as made_name"},
		Lateness: 10 * time.Minute,
		LeavesOut: "acts on the data itself unless data access logs are on, or that a program left " +
			"running under a service account is its doing",
	}
}

// duoAuth is Duo's authentication log.
func duoAuth() Source {
	return Source{
		Issuer: "duo", Tool: "Duo", Stream: "auth",
		Class: telemetry.ClassAuthentication, Activity: 1,
		Time: "isotimestamp", Layout: time.RFC3339,
		Actor: "user.key", Target: "application.name",
		Device:  "access_device.hostname",
		Message: "reason",
		Outcome: "result", Succeeded: []string{"success"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP: "access_device.ip.address",
		},
		Require: []string{"isotimestamp", "user.key", "result"},
		Keep: []string{"result", "reason", "factor", "user.name as user_name",
			"application.name as application", "access_device.location.country"},
		Lateness:  5 * time.Minute,
		LeavesOut: openSession,
	}
}

// crowdstrikeDetections is Falcon's detection stream.
func crowdstrikeDetections() Source {
	return Source{
		Issuer: "crowdstrike", Tool: "CrowdStrike Falcon",
		Stream: "detections",
		// A detection rather than an activity: this source has already
		// decided something is wrong, which is a different claim from a
		// log line and belongs in a different class.
		Class: telemetry.ClassDetection, Activity: 1,
		Time: "created_timestamp", Layout: time.RFC3339,
		Actor: "device.hostname", Target: "behaviors.filename",
		Device:  "device.device_id",
		Message: "behaviors.description",
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableHash:    "behaviors.sha256",
			telemetry.ObservableProcess: "behaviors.filename",
			telemetry.ObservableIP:      "device.external_ip",
		},
		Require: []string{"created_timestamp", "device.device_id",
			"behaviors.description"},
		Keep: []string{"max_severity_displayname", "status",
			"behaviors.tactic", "behaviors.technique",
			"behaviors.pattern_disposition", "device.platform_name"},
		Lateness:  2 * time.Minute,
		LeavesOut: "whatever Falcon raised no detection for",
	}
}

// jamfEvents is Jamf Pro's device event stream.
func jamfEvents() Source {
	return Source{
		Issuer: "jamf", Tool: "Jamf Pro", Stream: "events",
		Class: telemetry.ClassAccountChange, Activity: 1,
		Time: "eventTimestamp", Layout: time.RFC3339,
		Actor: "event.username", Device: "event.udid",
		Message: "webhook.webhookEvent",
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableHostname: "event.deviceName",
		},
		Require: []string{"eventTimestamp", "event.udid",
			"webhook.webhookEvent"},
		Keep: []string{"webhook.webhookEvent", "event.deviceName",
			"event.osVersion", "event.model", "event.serialNumber"},
		Lateness:  10 * time.Minute,
		LeavesOut: "what is done on a device or in Jamf Pro that sends no event",
	}
}

// githubAudit is an organisation's audit log.
//
// Worth having for a reason beyond completeness: a repository is where
// the code and the pipeline credentials live, so a change to who can
// reach it is a change to what an attacker inherits.
func githubAudit() Source {
	return Source{
		Issuer: "github", Tool: "GitHub", Stream: "audit",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		// GitHub writes milliseconds since the epoch rather than a
		// formatted time, and the layout says so instead of a mapping
		// quietly producing 1970.
		Time: "@timestamp", Layout: LayoutEpochMilli,
		Actor: "actor", Target: "repo", Message: "action",
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP: "actor_ip",
		},
		Require: []string{"@timestamp", "actor", "action"},
		Keep: []string{"action", "repo", "org", "business", "actor_ip",
			// The number behind a login, which outlasts the login; which key
			// was added and whose it is; and which run ended, begun when.
			"actor_id", "user", "fingerprint", "started_at", "run_attempt", "event as trigger"},
		Lateness: 5 * time.Minute,
		LeavesOut: "clones, fetches and pushes unless Git events are collected with it, or what an app, " +
			"a key or a token it set up does",
	}
}

// githubWebhook is what GitHub sends the moment something happens, which
// every plan has and the audit log's API is not needed for. Its records are
// the ones inbound.GitHubRecord makes of a delivery.
func githubWebhook() Source {
	return Source{
		Issuer: "github", Tool: "GitHub", Stream: "webhook",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		Time: "arrived", Layout: time.RFC3339Nano,
		Actor: "actor", Target: "repo", Message: "what",
		Require: []string{"arrived", "event"},
		Keep: []string{"event", "action", "account", "repo", "sender_type",
			"follows", "trigger", "delivery", "sha256", "actor_id", "deploy_key",
			"via", "app_id", "acted_at", "said_at", "same_act", "rerun", "hook_repo"},
		Lateness: time.Minute,
		LeavesOut: "clones and fetches, who cancelled a run or set a deployment's status, events the webhook " +
			"is not set to send, a delivery lost or not signed right, or what an app or a key it set up does",
	}
}

// kubernetesAudit is the API server's audit log.
func kubernetesAudit() Source {
	return Source{
		Issuer: "kubernetes", Tool: "Kubernetes", Stream: "audit",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		Time: "requestReceivedTimestamp", Layout: time.RFC3339Nano,
		Actor: "user.username", Target: "objectRef.resource",
		Message: "verb",
		// The HTTP status: two hundreds are the ordinary path and
		// enumerating them is shorter than enumerating the rest.
		Outcome:   "responseStatus.code",
		Succeeded: []string{"200", "201", "202", "204"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP: "sourceIPs",
		},
		Require: []string{"requestReceivedTimestamp", "user.username",
			"verb"},
		Keep: []string{"verb", "objectRef.resource",
			"objectRef.namespace", "objectRef.name",
			"responseStatus.code", "annotations",
			// One request is recorded at each stage of it, under one id.
			"auditID as same_act", "objectRef.subresource as subresource"},
		// The same request is the same thing asked for of the same object.
		Digests:  []string{"objectRef as request"},
		Lateness: 2 * time.Minute,
		LeavesOut: "requests the audit policy does not log, what is done in a shell, forward or watch " +
			"already open, which cluster a request was made to, or that a workload left running under another " +
			"account is its doing",
	}
}

// cloudflareFirewall is the edge's view of what was turned away.
func cloudflareFirewall() Source {
	return Source{
		Issuer: "cloudflare", Tool: "Cloudflare", Stream: "firewall",
		Class: telemetry.ClassHTTPActivity, Activity: 1,
		Time: "datetime", Layout: time.RFC3339,
		Target: "clientRequestPath", Message: "ruleId",
		Outcome: "action", Succeeded: []string{"allow", "log", "skip"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP:        "clientIP",
			telemetry.ObservableUserAgent: "userAgent",
			telemetry.ObservableHostname:  "clientRequestHTTPHost",
		},
		Require: []string{"datetime", "clientIP", "action"},
		Keep: []string{"action", "ruleId", "source",
			"clientCountry", "clientAsn", "clientRequestHTTPMethodName"},
		Lateness:  3 * time.Minute,
		LeavesOut: "requests no firewall rule matched",
	}
}

// salesforceLogin is Salesforce's login history.
//
// In the list because of UNC6395: in August 2025 OAuth tokens stolen from
// one integration vendor were used to query Salesforce across more than
// seven hundred organisations. The tell was in this log, and most of those
// organisations were not reading it.
func salesforceLogin() Source {
	return Source{
		Issuer: "salesforce", Tool: "Salesforce", Stream: "login",
		Class: telemetry.ClassAuthentication, Activity: 1,
		Time: "LoginTime", Layout: time.RFC3339,
		Actor: "UserId", Target: "Application",
		Message: "LoginType",
		Outcome: "Status", Succeeded: []string{"Success"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP: "SourceIp",
		},
		Require: []string{"LoginTime", "UserId", "Status"},
		Keep: []string{"Status", "LoginType", "Application",
			"ApiType", "Browser", "Platform", "CountryIso"},
		Lateness:  15 * time.Minute,
		LeavesOut: openSession,
	}
}

// slackAudit is an enterprise grid's audit log.
func slackAudit() Source {
	return Source{
		Issuer: "slack", Tool: "Slack", Stream: "audit",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		Time: "date_create", Layout: LayoutEpochSecond,
		Actor: "actor.user.id", Target: "entity.type",
		Person:  "actor.user.email",
		Message: "action",
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP:    "context.ip_address",
			telemetry.ObservableEmail: "actor.user.email",
		},
		Require:   []string{"date_create", "actor.user.id", "action"},
		Keep:      []string{"action", "entity.type", "context.ua"},
		Lateness:  10 * time.Minute,
		LeavesOut: "messages and reads, or what an app or a token it set up does",
	}
}

// snowflakeLogins is the data warehouse's login history.
//
// Here because a warehouse is where the copies of everything end up, so a
// credential that works against it is worth more than most.
func snowflakeLogins() Source {
	return Source{
		Issuer: "snowflake", Tool: "Snowflake", Stream: "logins",
		Class: telemetry.ClassAuthentication, Activity: 1,
		Time: "EVENT_TIMESTAMP", Layout: time.RFC3339,
		Actor: "USER_NAME", Target: "CLIENT_IP",
		Message: "EVENT_TYPE",
		Outcome: "IS_SUCCESS", Succeeded: []string{"YES"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP: "CLIENT_IP",
		},
		Require: []string{"EVENT_TIMESTAMP", "USER_NAME", "IS_SUCCESS"},
		Keep: []string{"IS_SUCCESS", "ERROR_MESSAGE",
			"FIRST_AUTHENTICATION_FACTOR", "SECOND_AUTHENTICATION_FACTOR",
			"REPORTED_CLIENT_TYPE"},
		Lateness:  30 * time.Minute,
		LeavesOut: openSession,
	}
}

// linuxAuditd is a machine with no API, whose lines somebody ships.
//
// The on-premise case, and it is different in kind from the rest: there is
// no vendor to change a field name, and instead the risk is that whoever
// configured the shipper chose different keys from whoever wrote this. The
// requirement list is short for that reason.
func linuxAuditd() Source {
	return Source{
		Issuer: "auditd", Tool: "Linux auditd", Stream: "events",
		Class: telemetry.ClassProcessActivity, Activity: 1,
		From: "type",
		Activities: map[string]uint8{
			"EXECVE": 1, "SYSCALL": 1, "USER_LOGIN": 1, "USER_AUTH": 1,
		},
		Time: "@timestamp", Layout: time.RFC3339,
		Actor: "auid", Device: "host", Message: "type",
		Outcome: "res", Succeeded: []string{"success"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableProcess:  "exe",
			telemetry.ObservableHostname: "host",
		},
		Require: []string{"@timestamp", "host", "type"},
		// A connect's syscall name and its decoded address and port are kept
		// beside the rest: the aertun-collector decodes SOCKADDR into exactly
		// these fields (internal/collector/auditd.go) and ships them in the
		// record, and a mapping that drops them stores a connect as a bare
		// SYSCALL — evidence recorded on the endpoint and lost at the door.
		// execve records carry none of the three, so the fields are empty for
		// them and a rule that never reads them is unaffected.
		Keep: []string{"type", "exe", "auid", "uid", "res", "key",
			"comm", "tty", "syscall", "addr", "port"},
		Lateness: time.Minute,
		LeavesOut: "what no audit rule watches, or that a program left running under another account is " +
			"its doing",
	}
}

// evmLogs is the events one contract emits on an EVM chain, as a block
// explorer decodes them.
func evmLogs() Source {
	return Source{
		Issuer: "evm", Tool: "EVM chain", Stream: "logs",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		Time: "block_timestamp", Layout: time.RFC3339,
		// The contract is who acted: the event is its own statement that
		// something about it changed. Who sent the transaction is not in a
		// log, and naming them would be a guess from an argument.
		Actor: "contract", Message: "event",
		// The signature is what the chain itself recorded. The decoded
		// name comes from the explorer, only for a verified contract, so
		// it is kept and not required.
		Require: []string{"block_timestamp", "contract", "signature"},
		Keep: []string{"event", "event_id", "signature", "tx", "block_number",
			"log_index", "arg0_name", "arg0", "arg1_name", "arg1",
			"arg2_name", "arg2"},
		// A block is final in minutes, and an explorer indexes behind it.
		Lateness:  10 * time.Minute,
		LeavesOut: "what a contract does without emitting an event",
	}
}

// otelGenAI is what a GenAI span becomes when it is pushed here over OTLP.
//
// The records are built by internal/otlp from OpenTelemetry's GenAI semantic
// conventions, so this mapping's paths are that package's field names rather
// than a vendor's. The fields it keeps are exactly the ones the agent
// failure catalogue needs — operation, tool, model, tokens, conversation and
// trace — and never the content of a prompt or completion: those are dropped
// at the boundary and only their lengths survive, because a prompt is
// attacker-influenced text and the event model already treats message that
// way.
func otelGenAI() Source {
	return Source{
		Issuer: "otel", Tool: "OpenTelemetry GenAI", Stream: "genai",
		// An agent acting is an API activity: it called a tool or a model,
		// and whether that is normal is a question about the call, not about
		// a sign-in or a process.
		Class: telemetry.ClassAPIActivity, Activity: 1,
		Time: "time", Layout: time.RFC3339Nano,
		// The agent identity: gen_ai.agent.id where the SDK set it, and the
		// service.name of the emitting process where it did not. Requiring
		// it refuses a span that attributes its actions to nobody, which is
		// the one thing no detection can work around.
		Actor:   "agent",
		Target:  "model",
		Message: "operation",
		// A span status of error is a call that did not complete; unset and
		// ok are the ordinary paths.
		Outcome: "status", Succeeded: []string{"ok"},
		Require: []string{"time", "agent", "trace_id", "operation", "status"},
		Keep: []string{"operation", "tool", "model", "status", "tokens_in",
			"tokens_out", "conversation", "trace_id", "span_id", "span_name",
			"service", "agent_name", "system", "duration_ms", "prompt_bytes",
			"completion_bytes", "content_events", "content_bytes", "via",
			"gateway_key", "team", "sampling_threshold"},
		// SDKs batch (five seconds by default) and a collector adds its own
		// queue, so a couple of minutes covers the push without pretending
		// the stream is a batch import.
		Lateness: 2 * time.Minute,
	}
}

// openaiAudit is the API Platform organisation's audit log.
//
// The shape is the one the openai-python admin types are generated from
// (src/openai/types/admin/organization/audit_log_list_response.py; the API
// reference is developers.openai.com's Admin → organization → audit_logs
// list method): an id, effective_at in seconds since the epoch, a type, an
// actor union of a console session or an API key, and one type-specific
// payload under a key that is the event type itself — with dots in it,
// which the connector reads through the escaped path form.
//
// The class is API activity rather than authentication even though sign-ins
// are in the feed, because they are a minority of it: the log is the audit
// trail of keys, roles and projects, and the majority of its records are
// administrative actions. The sign-ins still tell their own story through
// the type, which is kept.
func openaiAudit() Source {
	return Source{
		Issuer: "openai", Tool: "OpenAI", Stream: "audit",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		// OpenAI writes the event time as seconds since the epoch.
		Time: "effective_at", Layout: LayoutEpochSecond,
		// A session actor is a person in the console; the other half of the
		// actor union is an API key, whose owner is kept instead. Not
		// required, because an api_key actor has no session user and
		// requiring one would drop exactly the machine events this source
		// exists to see.
		Actor:   "actor.session.user.id",
		Person:  "actor.session.user.email",
		Target:  "project",
		Message: "type",
		// The type carries the outcome for the events that have one:
		// login.failed and logout.failed are the failures of this feed, and
		// everything else completed by the time it was recorded.
		Outcome: "type", Failed: []string{"login.failed", "logout.failed"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP: "actor.session.ip_address",
		},
		Require: []string{"effective_at", "id", "type"},
		Keep: []string{"id", "type", "email", "actor.session.ip_address",
			"acting_key", "key_owner", "key_owner_email",
			"key_service_account", "project", "project_name", "created_key",
			"updated_key", "deleted_key", "invite_email", "invite_role",
			"role_principal", "role_resource", "added_user", "added_role",
			"service_account", "login_error"},
		// The log is written as the action happens; a few minutes covers a
		// batched read.
		Lateness:  5 * time.Minute,
		LeavesOut: "requests to the models, or what is done with a key it made",
	}
}

// anthropicAudit is the Compliance API's activity feed.
//
// The shape is documented at
// platform.claude.com/docs/en/api/compliance/activities/list: an id, a
// created_at in RFC 3339 with microseconds, an organization, a type, and an
// actor that is a discriminated union — a user, an API key, an admin key,
// an unauthenticated address, Anthropic itself, a system process or a SCIM
// sync. Activities are queryable within a minute of occurring and kept six
// years; conversation content is in other endpoints of the same API and
// never in this feed.
//
// The same reasoning as OpenAI for the class. The user_actor identity is
// the join and the rest are kept as they arrive, so a detection on the
// machine actors does not depend on a person existing.
func anthropicAudit() Source {
	return Source{
		Issuer: "anthropic", Tool: "Anthropic", Stream: "audit",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		Time: "created_at", Layout: time.RFC3339Nano,
		Actor:   "actor.user_id",
		Person:  "actor.email_address",
		Message: "type",
		// The failed sign-ins this feed records: sso_login_failed and
		// magic_link_login_failed name their own outcome in the type, and
		// the rest of the feed happened or it would not be there.
		Outcome: "type",
		Failed:  []string{"sso_login_failed", "magic_link_login_failed"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP:        "actor.ip_address",
			telemetry.ObservableUserAgent: "actor.user_agent",
			telemetry.ObservableEmail:     "actor.email_address",
		},
		Require: []string{"created_at", "id", "type"},
		Keep: []string{"id", "type", "organization_id", "actor_kind",
			"actor.ip_address", "actor.user_agent",
			"unauthenticated_email", "acting_api_key", "acting_admin_key",
			"acting_service_account", "anthropic_service", "api_key_id",
			"admin_api_key_id", "target_user", "target_user_email",
			"role_now", "role_was", "invite", "auth_method", "mfa_method"},
		// Activities are queryable within a minute of occurring; the read
		// is scheduled, so two minutes covers it.
		Lateness:  2 * time.Minute,
		LeavesOut: "requests to the models, or what is done with a key it made",
	}
}

// litellmRequests is a LiteLLM proxy's record of each call made through it:
// the StandardLoggingPayload its generic_api logger sends, one object per
// call (docs.litellm.ai, proxy/logging_spec).
//
// The actor is the virtual key the call came on, by its hash: the gateway
// authenticated it, so it is the one identity here that the agent did not
// state about itself, and a hash is not reused when a key is renamed. Its
// alias, team and owner are kept beside it for whoever reads the event.
// What was asked and answered — messages and response — is never read:
// it is somebody's data, and a prompt is written by whoever talks to the
// agent, including whoever attacks it.
func litellmRequests() Source {
	return Source{
		Issuer: "litellm", Tool: "LiteLLM", Stream: "requests",
		Class: telemetry.ClassAPIActivity, Activity: 1,
		Time: "startTime", Layout: LayoutEpochFraction,
		Actor:   "metadata.user_api_key_hash",
		Person:  "metadata.user_api_key_user_email",
		Target:  "model",
		Message: "call_type",
		Outcome: "status", Succeeded: []string{"success"},
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP:    "metadata.requester_ip_address",
			telemetry.ObservableEmail: "metadata.user_api_key_user_email",
		},
		Require: []string{"startTime", "id", "call_type", "status", "metadata.user_api_key_hash"},
		Keep: []string{"id", "trace_id", "call_type", "status", "model", "model_group", "api_base",
			"response_cost", "total_tokens", "prompt_tokens", "completion_tokens", "cache_hit",
			"end_user", "metadata.user_api_key_alias", "metadata.user_api_key_team_id",
			"metadata.user_api_key_team_alias", "metadata.user_api_key_user_id",
			"metadata.user_api_key_org_id", "metadata.user_api_key_request_route",
			"metadata.mcp_tool_call_metadata.namespaced_tool_name",
			"metadata.mcp_tool_call_metadata.mcp_server_name",
			"status_fields.llm_api_status", "status_fields.guardrail_status",
			"error_information.error_class", "error_information.error_code"},
		// The logger batches and flushes every five seconds by default
		// (DEFAULT_FLUSH_INTERVAL_SECONDS); a minute covers a slow flush.
		Lateness:  time.Minute,
		LeavesOut: "requests that do not go through the gateway",
	}
}

// wazuhAlerts is a Wazuh manager's alerts, one object each, as alerts.json
// holds them and as its integrator hands each to a script
// (integrations/wazuh). Tested on alerts a 4.14.10 manager raised.
//
// A detection rather than an activity: Wazuh has already decided each is
// worth raising, at a level from 0 to 15 carried as raw.level for a rule to
// read. The actor is the user a decoder found acting, the target the one
// acted on, and the device the agent that saw it. The full log line is kept:
// it is the evidence, and it is whatever was written to the log, so a rule
// reads it as text and never as an instruction.
func wazuhAlerts() Source {
	return Source{
		Issuer: "wazuh", Tool: "Wazuh", Stream: "alerts",
		Class: telemetry.ClassDetection, Activity: 1,
		Time: "timestamp", Layout: "2006-01-02T15:04:05.000-0700",
		Actor: "data.srcuser", Target: "data.dstuser", Device: "agent.name",
		Alert:   "id",
		Message: "rule.description",
		Observables: map[telemetry.ObservableKind]string{
			telemetry.ObservableIP:   "data.srcip",
			telemetry.ObservableHash: "syscheck.sha256_after",
			telemetry.ObservableFile: "syscheck.path",
		},
		Require: []string{"timestamp", "id", "rule.id", "rule.level", "rule.description", "agent.name"},
		Keep: []string{"rule.id as rule", "rule.level as level", "rule.groups as groups",
			"rule.mitre.id as mitre", "rule.firedtimes as fired", "agent.id as agent_id",
			"agent.ip as agent_ip", "manager.name as manager", "decoder.name as decoder", "location",
			"data.srcport as srcport", "data.dstip as dstip", "syscheck.event as fim_event", "full_log"},
		// The integrator hands an alert over as it is written; alerts.json
		// collected by file is as late as the collection.
		Lateness:  2 * time.Minute,
		LeavesOut: "whatever no Wazuh rule raised an alert for",
	}
}
