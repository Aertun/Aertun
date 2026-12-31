// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

// Package lineage is the effect-lineage index: who was given authority by
// whom, and what was done under each grant of it. It answers the question a
// recall begins with: name a grant, and see every grant delegated from it
// and every action taken under any of them, each with what could put it
// back.
//
// The tree is built from what the store already holds, with no new record
// written to make it:
//   - a person holds consents, and the tokens issued to them;
//   - a consent has the tokens issued under it;
//   - a token has the tokens exchanged from it;
//   - an agent has its runs (run tokens, agent/run) and its sessions
//     (agent/session: a Claude Code session, a proxy's);
//   - an action is a receipt naming a grant, under that grant's node, or
//     one naming only an actor that is an agent, under the agent;
//   - a guarded call is a hook's record of a call before it ran, with the
//     snapshot that undoes it.
//
// Build is pure: records in, a forest out. What reads the store is the
// command's.
package lineage

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Kind is what a node is.
type Kind string

const (
	Person  Kind = "person"
	Consent Kind = "consent"
	Token   Kind = "token"
	Agent   Kind = "agent"
	Run     Kind = "run"
	Session Kind = "session"
)

// Node is one grant of authority, the grants delegated from it, and what
// was done under it.
type Node struct {
	ID       string    `json:"id"` // kind:key, as `aertun lineage` takes it
	Kind     Kind      `json:"kind"`
	Label    string    `json:"label,omitempty"`
	Revoked  bool      `json:"revoked,omitempty"`
	Children []*Node   `json:"children,omitempty"`
	Actions  []Action  `json:"actions,omitempty"`
	Guarded  []Guarded `json:"guarded,omitempty"`
}

// Action is one party's receipt of an action.
type Action struct {
	At      time.Time `json:"at"`
	Issuer  string    `json:"issuer"`
	Vantage string    `json:"vantage"`
	Tool    string    `json:"tool"`
	Target  string    `json:"target"`
	Outcome string    `json:"outcome,omitempty"`
	Actor   string    `json:"actor,omitempty"`
	Grant   string    `json:"grant,omitempty"`
	Args    string    `json:"args_sha256,omitempty"` // the digest of its arguments, hex
	Index   int       `json:"index"`                 // in the receipt log
}

// Guarded is a call a hook recorded before it ran, and the snapshot that
// puts back what it changed.
type Guarded struct {
	At       time.Time `json:"at"`
	Agent    string    `json:"agent"`
	Session  string    `json:"session,omitempty"`
	Tool     string    `json:"tool"`
	Reach    string    `json:"reach"`
	Decision string    `json:"decision"`
	Snapshot string    `json:"snapshot,omitempty"`
	Kind     string    `json:"kind"`                  // files, tree or none
	Args     string    `json:"args_sha256,omitempty"` // as the call's receipt holds it
	Undone   bool      `json:"undone,omitempty"`      // put back by aertun hook undo
	// Recalled is when a recall put back what the call changed.
	Recalled *time.Time `json:"recalled,omitempty"`
	Seq      int64      `json:"seq"` // in the audit log
}

// Records are what Build reads.
type Records struct {
	Agents   []AgentRecord
	Runs     []RunRecord
	Tokens   []TokenRecord
	Consents []ConsentRecord
	Actions  []Action
	Guarded  []Guarded
}

type AgentRecord struct {
	Name     string
	Owner    string
	Disabled bool
}

// RunRecord is a run token minted for an agent.
type RunRecord struct {
	Agent, Run string
	At         time.Time
	Tools      string
}

type TokenRecord struct {
	ID, Name, Principal, Parent, Consent string
	Revoked                              bool
}

type ConsentRecord struct {
	ID, Principal, Agent string
	Revoked              bool
}

// Forest is every node, by id, and the roots.
type Forest struct {
	nodes map[string]*Node
	roots []*Node
}

// Node is the node with this id, or one an argument names (see Resolve).
func (f *Forest) Node(id string) (*Node, bool) {
	n, ok := f.nodes[id]
	return n, ok
}

// Roots are the nodes no other holds: people and agents.
func (f *Forest) Roots() []*Node { return f.roots }

// Resolve finds the node an argument names: an id (kind:key), an agent's
// name, an agent/run or agent/session, a token id or a consent id.
func (f *Forest) Resolve(arg string) (*Node, error) {
	if n, ok := f.nodes[arg]; ok {
		return n, nil
	}
	var found []*Node
	for _, k := range []Kind{Agent, Run, Session, Token, Consent, Person} {
		if n, ok := f.nodes[string(k)+":"+arg]; ok {
			found = append(found, n)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("nothing here is named %q: an agent, agent/run, agent/session, a token id, a consent id "+
			"or person:WHO", arg)
	case 1:
		return found[0], nil
	}
	var ids []string
	for _, n := range found {
		ids = append(ids, n.ID)
	}
	return nil, fmt.Errorf("%q names more than one: %s", arg, strings.Join(ids, ", "))
}

// Build makes the forest.
func Build(r Records) *Forest {
	f := &Forest{nodes: map[string]*Node{}}
	child := map[string]bool{}
	get := func(kind Kind, key, label string) *Node {
		id := string(kind) + ":" + key
		if n, ok := f.nodes[id]; ok {
			if label != "" && n.Label == "" {
				n.Label = label
			}
			return n
		}
		n := &Node{ID: id, Kind: kind, Label: label}
		f.nodes[id] = n
		return n
	}
	link := func(parent, c *Node) {
		if child[c.ID] {
			return
		}
		child[c.ID] = true
		parent.Children = append(parent.Children, c)
	}
	agents := map[string]bool{}
	for _, a := range r.Agents {
		n := get(Agent, a.Name, "owned by "+a.Owner)
		n.Revoked = a.Disabled
		agents[a.Name] = true
	}
	// agentOf is the agent a grant of the form agent/rest belongs to.
	agentOf := func(grant string) (string, bool) {
		name, rest, ok := strings.Cut(grant, "/")
		return name, ok && rest != "" && agents[name]
	}
	runs := map[string]bool{}
	for _, run := range r.Runs {
		key := run.Agent + "/" + run.Run
		runs[key] = true
		label := "minted " + run.At.UTC().Format(time.RFC3339)
		if run.Tools != "" {
			label += " for " + run.Tools
		}
		link(get(Agent, run.Agent, ""), get(Run, key, label))
	}
	// grantNode is the node a receipt's or a record's grant names.
	grantNode := func(grant string) *Node {
		if grant == "" {
			return nil
		}
		if runs[grant] {
			return f.nodes[string(Run)+":"+grant]
		}
		if name, ok := agentOf(grant); ok {
			s := get(Session, grant, "")
			link(f.nodes[string(Agent)+":"+name], s)
			return s
		}
		if n, ok := f.nodes[string(Token)+":"+grant]; ok {
			return n
		}
		return nil
	}
	for _, c := range r.Consents {
		n := get(Consent, c.ID, "for "+c.Agent)
		n.Revoked = c.Revoked
		link(get(Person, c.Principal, ""), n)
	}
	for _, t := range r.Tokens {
		n := get(Token, t.ID, t.Name)
		n.Revoked = t.Revoked
	}
	for _, t := range r.Tokens {
		n := f.nodes[string(Token)+":"+t.ID]
		switch {
		case t.Parent != "" && f.nodes[string(Token)+":"+t.Parent] != nil:
			link(f.nodes[string(Token)+":"+t.Parent], n)
		case t.Consent != "" && f.nodes[string(Consent)+":"+t.Consent] != nil:
			link(f.nodes[string(Consent)+":"+t.Consent], n)
		case strings.HasPrefix(t.Name, "agent:") && agents[strings.TrimPrefix(t.Name, "agent:")]:
			link(f.nodes[string(Agent)+":"+strings.TrimPrefix(t.Name, "agent:")], n)
		case strings.HasPrefix(t.Name, "agent:"):
			// agent:NAME/RUN, a run's own credential.
			if g := grantNode(strings.TrimPrefix(t.Name, "agent:")); g != nil {
				link(g, n)
				continue
			}
			link(get(Person, t.Principal, ""), n)
		default:
			link(get(Person, t.Principal, ""), n)
		}
	}
	for _, a := range r.Actions {
		n := grantNode(a.Grant)
		if n == nil && agents[a.Actor] {
			n = f.nodes[string(Agent)+":"+a.Actor]
		}
		if n == nil {
			continue // a party's action under nothing this store granted
		}
		n.Actions = append(n.Actions, a)
	}
	for _, g := range r.Guarded {
		n := grantNode(g.Agent + "/" + g.Session)
		if g.Session == "" || n == nil {
			if !agents[g.Agent] {
				continue
			}
			n = get(Agent, g.Agent, "")
		}
		n.Guarded = append(n.Guarded, g)
	}
	for _, n := range f.nodes {
		sort.Slice(n.Actions, func(i, j int) bool { return n.Actions[i].At.Before(n.Actions[j].At) })
		sort.Slice(n.Guarded, func(i, j int) bool { return n.Guarded[i].At.Before(n.Guarded[j].At) })
		sort.Slice(n.Children, func(i, j int) bool { return n.Children[i].ID < n.Children[j].ID })
		if !child[n.ID] {
			f.roots = append(f.roots, n)
		}
	}
	sort.Slice(f.roots, func(i, j int) bool { return f.roots[i].ID < f.roots[j].ID })
	return f
}

// Walk visits n and every node under it, depth first.
func Walk(n *Node, visit func(n *Node, depth int)) {
	var walk func(*Node, int)
	walk = func(n *Node, d int) {
		visit(n, d)
		for _, c := range n.Children {
			walk(c, d+1)
		}
	}
	walk(n, 0)
}

// Under is every action and guarded call in n's subtree, newest first: the
// order a recall puts them back in.
func Under(n *Node) ([]Action, []Guarded) {
	var as []Action
	var gs []Guarded
	Walk(n, func(m *Node, _ int) {
		as = append(as, m.Actions...)
		gs = append(gs, m.Guarded...)
	})
	sort.Slice(as, func(i, j int) bool { return as[i].At.After(as[j].At) })
	sort.Slice(gs, func(i, j int) bool { return gs[i].At.After(gs[j].At) })
	return as, gs
}
