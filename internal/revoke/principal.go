// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package revoke

import "strings"

// awsPrefix is how the AWS connector writes an identity: the issuer, then
// the ARN CloudTrail recorded.
const awsPrefix = "aws:"

// Principal is who an identity is, for matching: itself, except that an AWS
// role is one principal however it is written.
//
// AWS gives each use of a role a new ARN, with the name the caller chose for
// the session at its end. Matched as written, a role that was stopped and
// came back under another session name was a stranger, and the proof said it
// had stopped. That a session is its role is not a guess: the ARN says so,
// and a role's name is unique in its account whatever path it was made
// under, which the session's ARN leaves out.
func Principal(id string) string {
	partition, account, role, _, ok := awsRole(id)
	if !ok {
		return id
	}
	return awsPrefix + "arn:" + partition + ":iam::" + account + ":role/" + role
}

// Session reports whether an identity is one session of an AWS role, whose
// name nothing keeps from being different the next time. A session of a role
// IAM Identity Center made is not one: its name is the person who signed in,
// every time, and the role is everybody who may.
func Session(id string) bool {
	_, _, role, session, ok := awsRole(id)
	return ok && session && !strings.HasPrefix(role, "AWSReservedSSO_")
}

// key is what an identity is found by. AWS does not tell the names in an
// account apart by case, nor GitHub its logins, nor Microsoft and Google
// their addresses, so a stop declared in one spelling holds for all of them.
func key(id string) string {
	if _, _, _, session, ok := awsRole(id); ok && !session {
		id = Principal(id)
	}
	return fold(id)
}

func fold(id string) string {
	switch issuer, _, _ := strings.Cut(id, ":"); issuer {
	case "aws", "github", "azure", "entra", "gcp", "workspace":
		return strings.ToLower(id)
	}
	return id
}

// Same reports whether two declared identities are one.
func Same(a, b string) bool { return key(a) == key(b) }

// awsRole takes an AWS role's ARN apart: arn:P:iam::A:role/PATH/NAME, or a
// session of it, arn:P:sts::A:assumed-role/NAME/SESSION.
func awsRole(id string) (partition, account, role string, session, ok bool) {
	arn, found := strings.CutPrefix(id, awsPrefix)
	if !found {
		return "", "", "", false, false
	}
	f := strings.SplitN(arn, ":", 6)
	if len(f) != 6 || f[0] != "arn" || f[1] == "" || f[3] != "" || f[4] == "" {
		return "", "", "", false, false
	}
	parts := strings.Split(f[5], "/")
	switch {
	case f[2] == "sts" && parts[0] == "assumed-role" && len(parts) == 3:
		role, session = parts[1], true
	case f[2] == "sts" && parts[0] == "assumed-role" && len(parts) == 2:
		role = parts[1]
	case f[2] == "iam" && parts[0] == "role" && len(parts) >= 2:
		role = parts[len(parts)-1]
	}
	return f[1], f[4], role, session, role != ""
}
