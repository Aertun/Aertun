// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package revoke

import "testing"

// A role is one principal however AWS writes it, and nothing else is folded
// into anything.
func TestAnAWSRoleIsOnePrincipal(t *testing.T) {
	const role = "aws:arn:aws:iam::111122223333:role/triage"
	for in, want := range map[string]struct {
		who     string
		session bool
	}{
		role: {role, false},
		"aws:arn:aws:iam::111122223333:role/service/agents/triage":             {role, false},
		"aws:arn:aws:sts::111122223333:assumed-role/triage/run-1":              {role, true},
		"aws:arn:aws-us-gov:sts::111122223333:assumed-role/triage/a@b.example": {"aws:arn:aws-us-gov:iam::111122223333:role/triage", true},
		"aws:arn:aws:sts::999999999999:assumed-role/triage/run-1":              {"aws:arn:aws:iam::999999999999:role/triage", true},
		"aws:arn:aws:iam::111122223333:user/triage":                            {"aws:arn:aws:iam::111122223333:user/triage", false},
		"aws:arn:aws:sts::111122223333:federated-user/triage":                  {"aws:arn:aws:sts::111122223333:federated-user/triage", false},
		"aws:arn:aws:sts::111122223333:assumed-role/triage":                    {role, false},
		"aws:arn:aws:iam::111122223333:role/":                                  {"aws:arn:aws:iam::111122223333:role/", false},
		"okta:arn:aws:sts::111122223333:assumed-role/triage/run-1":             {"okta:arn:aws:sts::111122223333:assumed-role/triage/run-1", false},
		"aws:arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_1a2b/dana@acme.example": {
			"aws:arn:aws:iam::111122223333:role/AWSReservedSSO_Admin_1a2b", false},
		"aws:": {"aws:", false},
		"":     {"", false},
	} {
		if got := Principal(in); got != want.who || Session(in) != want.session {
			t.Errorf("%q is %q (session %v), want %q (%v)", in, got, Session(in), want.who, want.session)
		}
	}
}
