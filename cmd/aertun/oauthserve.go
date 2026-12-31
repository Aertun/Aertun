// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net"
	"net/http"
	"path/filepath"

	"github.com/aertun/aertun/internal/admin"
	"github.com/aertun/aertun/internal/audit"
	"github.com/aertun/aertun/internal/auth"
	"github.com/aertun/aertun/internal/config"
	"github.com/aertun/aertun/internal/oauthas"
)

// The authorization server, mounted beside the console (internal/oauthas).
//
// Its endpoints answer the agent interface's 401: a client that follows the
// resource's RFC 9728 document to its OAuth conclusion now finds a real
// issuer — /oauth/authorize asks the person signed in to the console whether
// the agent may act for them, /oauth/token mints a /mcp-bound credential
// under PKCE and a DPoP key, and /token/exchange composes that credential
// with the agent's own into an on-behalf-of token. Every hook below is a
// thing that already existed somewhere in this store; the server owns a
// protocol and no state of its own beyond minutes-short codes.

// publicOrigin is the origin this server names itself by: admin.base_url
// when the operator has set it — their own statement of where it is
// reached, which the configuration has already checked is an origin — and
// otherwise the listen address, with the scheme the TLS-proxy setting
// gives. The authorization server's metadata and the agent interface's
// resource document are named by it; with admin.base_url set, the token
// exchange's audience, the resource /mcp checks a token against, the DPoP
// proofs both check, and the console's enrolment links and feeds name the
// same origin (admin.Server.Origin, mcpRequestURL), so behind a proxy none
// of them disagree.
func publicOrigin(cfg *config.Config, addr string) string {
	if base := cfg.Raw("admin.base_url"); base != "" {
		return base
	}
	scheme := "http"
	if cfg.Bool("admin.behind_tls_proxy") {
		scheme = "https"
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		return scheme + "://" + net.JoinHostPort(openedAs(host), port)
	}
	return scheme + "://" + addr
}

// openedAs is the host a person opens the console at for the host it
// listens on. An address bound to every interface — 0.0.0.0, ::, or none,
// as a container listens — names no host of its own, and a browser on this
// machine opens it as localhost; naming the bind address instead gave an
// issuer and an origin no client could use, and refused the consent form
// the browser posted from localhost. Reached from anywhere else, the
// operator names the origin with admin.base_url, which wins over this.
func openedAs(host string) string {
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		return "localhost"
	}
	return host
}

// consentsPath is the consent register, beside the registry it is consulted
// with and with its permissions: like agents.json it names who may act.
func consentsPath(root string) string {
	return filepath.Join(root, "consents.json")
}

func consentStore(root string) oauthas.Store {
	return oauthas.Store{Path: consentsPath(root)}
}

// mountOAuthAS puts the authorization server on the console's mux.
//
// The issuer is the origin the operator chose (mountMCP names the same one
// in the resource document), and the resource is the agent interface — the
// one audience this server issues for, so a token taken from it opens /mcp
// and nothing else.
func mountOAuthAS(mux *http.ServeMux, root string, cfg *config.Config, addr string, srv *admin.Server) {
	// The issuer is the origin the operator chose, not the one the
	// process happens to listen on: behind a reverse proxy the listen
	// address is loopback and the real origin is in admin.base_url,
	// the same setting the console and the SIEM stream already use.
	origin := publicOrigin(cfg, addr)

	as := &oauthas.Server{
		Issuer:   origin,
		Resource: origin + "/mcp",
		// The person reading the consent page is in the console: it draws
		// the console's wordmark, from the console's own template.
		Brand:     srv.Lockup(),
		Icon:      admin.SignedOutIcon(),
		SourceURL: admin.SourceURL,
		Consents:  consentStore(root),
		Agents:    agentStore(root),
		// The person approving is the person signed in to the console: the
		// session, two factors, held to the same rules requireAuth holds —
		// decided by the console's own machinery (admin.Server.Session),
		// because a second implementation of "who is signed in" would be a
		// second thing to get wrong.
		Identity: srv.Session,
		// The policy, loaded fresh: a consent delegates what a person
		// holds, and what they hold is what the policy says now, not what
		// it said when this process started.
		Can: func(person string, act auth.Action, resource string) bool {
			pol, err := loadPolicy(root)
			if err != nil {
				// Unreadable is refused, the same line the command line
				// and the console hold: a consent recorded against a
				// policy nobody could read would be authority minted in
				// the dark.
				return false
			}
			return pol.Evaluate(person, act, resource).Allowed
		},
		Tokens: func() (*auth.TokenStore, func(*auth.TokenStore) error, error) {
			ts, err := loadTokens(root)
			if err != nil {
				return nil, nil, err
			}
			return ts, func(t *auth.TokenStore) error { return saveTokens(root, t) }, nil
		},
		Audit: func(action, resource string, detail map[string]string) {
			record(root, audit.Record{
				Action: action, Resource: resource, Outcome: audit.Success,
				Principal: detail["by"], Kind: audit.KindHuman, Verified: true,
				Detail: detail,
			})
		},
		SameOrigin: func(o string) bool { return mcpOrigins(cfg, addr)[o] },
	}
	mux.Handle(oauthas.MetadataPath, as)
	mux.Handle("/oauth/", as)
}
