// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"net/url"
	"regexp"
	"strings"
)

// WithoutCredentials is s with every address in it written without the
// credentials an address can carry: a user and password become "…@", a
// query "?…" and a fragment "#…". The scheme, the host and the path stay,
// so the record still says where.
//
// Done here, where every record is written, rather than by each writer. The
// guard on the names of details (ForbiddenKey) never looked at values, so an
// address went into the log as it was given: a collector's token in
// `aertun config set siem.stream.url`, the key in a signal receiver's
// address, and either again in every error that quoted the address it could
// not reach. The auditor reads the log and should learn nothing they could
// post or sign in with, and every copy of it streamed to a SIEM is as good
// as the log. A writer that remembers is one writer; the log is all of them,
// on every surface.
//
// It is the second line and not the first. In a sentence, where an address
// ends and whether "a/b@c" is a password or a person can only be guessed, and
// a secret that is the path itself, as in a chat tool's incoming-webhook
// address, looks like any other path. A value known to be an address is
// written by OnlyWhere.
//
// Exported for whatever compares a value with the record of it: the value as
// the log wrote it is this.
func WithoutCredentials(s string) string {
	if strings.Contains(s, `:\/\/`) {
		// As JSON may write it.
		s = strings.ReplaceAll(s, `\/`, "/")
	}
	s = encoded.ReplaceAllStringFunc(s, func(a string) string {
		plain, err := url.PathUnescape(a)
		if err == nil && WithoutCredentials(plain) == plain {
			return a
		}
		return a[:strings.Index(strings.ToUpper(a), "%3A%2F%2F")+len("%3A%2F%2F")] + "…"
	})
	s = noScheme.ReplaceAllString(s, "$1…@$2")
	s = slashes.ReplaceAllString(s, "$1…@")
	s = named.ReplaceAllString(s, "$1…")
	if !strings.Contains(s, "://") {
		return s
	}
	var b strings.Builder
	rest := s
	for {
		i := strings.Index(rest, "://")
		if i < 0 {
			break
		}
		start := i
		for start > 0 && schemeByte(rest[start-1]) {
			start--
		}
		// An apostrophe is a byte an address can hold, so it ends only one
		// that another opened.
		quoted := start > 0 && rest[start-1] == '\''
		end := i + len("://")
		for end < len(rest) && !endsAddress(rest[end]) && !(quoted && rest[end] == '\'') &&
			!anotherFollows(rest[end:]) {
			end++
		}
		// A password with a space or a quote in it ended what was read as
		// the address: "https://dana:pa" is no host and no port.
		if host := rest[i+len("://") : end]; !strings.ContainsAny(host, "/?#@") && !hostAndPort(host) {
			more := rest[end:]
			if j := strings.IndexAny(more, "\r\n"); j >= 0 {
				more = more[:j]
			}
			if j := strings.Index(more, "://"); j >= 0 {
				more = more[:j]
			}
			if at := strings.LastIndexByte(more, '@'); at >= 0 {
				end += at + 1
				for end < len(rest) && !endsAddress(rest[end]) && !(quoted && rest[end] == '\'') {
					end++
				}
			}
		}
		b.WriteString(rest[:start])
		b.WriteString(addressWithoutCredentials(rest[start:end], i-start))
		rest = rest[end:]
	}
	b.WriteString(rest)
	return b.String()
}

// addressWithoutCredentials is one address, whose "://" is at sep.
func addressWithoutCredentials(a string, sep int) string {
	head, tail := a[:sep+len("://")], a[sep+len("://"):]
	host := tail
	if i := strings.IndexAny(tail, "/?#"); i >= 0 {
		host, tail = tail[:i], tail[i:]
	} else {
		tail = ""
	}
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = "…" + host[at:]
	} else if at := strings.LastIndexByte(tail, '@'); at >= 0 && (!hostAndPort(host) ||
		at > 0 && tail[at-1] != '/' && !strings.HasPrefix(tail[at:], "@sha256:") && !wellKnown(host)) {
		// A password with a "/", a "?" or a "#" in it, typed as it is,
		// ends what was read as the host early: "user:pa" of
		// "https://user:pa/ss@host/", which is no host and no port. Up to
		// the last "@" is taken as the user and password, and the rest
		// read again from there. Taking the host as it came wrote the
		// user and the password in clear, and the error that says such an
		// address does not parse quotes it whole.
		host, tail = "…@", tail[at+1:]
		if i := strings.IndexAny(tail, "/?#"); i >= 0 {
			host, tail = host+tail[:i], tail[i:]
		} else {
			host, tail = host+tail, ""
		}
	} else if !hostAndPort(host) {
		host = "…"
	}
	if i := strings.IndexByte(tail, ';'); i >= 0 && strings.Contains(tail[i:], "=") && !strings.ContainsAny(tail[:i], "?#") {
		// A path's own parameters (RFC 3986, 3.3).
		return head + host + tail[:i+1] + "…"
	}
	if i := strings.IndexAny(tail, "?#"); i >= 0 && i+1 < len(tail) {
		tail = tail[:i+1] + "…"
	}
	return head + host + tail
}

var (
	// encoded is an address written into another, or into a form.
	encoded = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*%3A%2F%2F[^\s"'<>&]+`)
	// noScheme is user:password@host with a port and no scheme, and slashes
	// one with no more than two slashes before it. With neither it reads
	// like one of this program's own names, issuer:person@example.com.
	noScheme = regexp.MustCompile(`((?:^|[\s"'=(,]))[^\s:/@"'=(,]+:[^\s@/][^\s@]*@([A-Za-z0-9.-]+:[0-9]{1,5}(?:[^0-9A-Za-z]|$))`)
	slashes  = regexp.MustCompile(`((?:^|[\s"'=(,])//)[^\s:/@]+:[^\s@]+@`)
	// named is a parameter that says it is a secret, wherever it stands.
	named = regexp.MustCompile(`(?i)((?:[?&;](?:[a-z_-]*(?:token|secret|password|passwd|signature)|api_?key|sig)|\s(?:password|passwd))=)[^\s&;"'<>]+`)
)

// wellKnown is whether a host is one the internet would know, or this machine:
// "t0ken" of "https://t0ken/x@example.com" is not.
func wellKnown(host string) bool {
	name, port, _ := strings.Cut(host, ":")
	return strings.HasPrefix(host, "[") || name == "localhost" || strings.Contains(name, ".") && port == ""
}

// OnlyWhere is a value known to be an address, or a list of them each with
// something after a bar, as the log may hold it: the scheme and the host.
// What a sentence only allows guessing is known here, so everything else is
// left out, and all of it when it does not read as an address.
func OnlyWhere(s string) string {
	if strings.TrimSpace(s) == "" {
		return s
	}
	var out []string
	for _, one := range strings.Split(s, ",") {
		one = strings.TrimSpace(one)
		u, err := url.Parse(one)
		if err != nil || u.Scheme == "" || u.Host == "" || !hostAndPort(u.Host) ||
			strings.ContainsAny(u.Path+u.Host, "@") || strings.ContainsAny(one, " \t\r\n") {
			out = append(out, "…")
			continue
		}
		at := u.Scheme + "://"
		if u.User != nil {
			at += "…@"
		}
		at += u.Host
		if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
			at += "/…"
		}
		out = append(out, at)
	}
	return strings.Join(out, ", ")
}

// hostAndPort reports whether s can be a host with an optional port: its
// colon, outside an IPv6 address's brackets, if it has one, is followed by
// digits or by nothing.
func hostAndPort(s string) bool {
	if strings.HasPrefix(s, "[") {
		i := strings.IndexByte(s, ']')
		if i < 0 {
			return false
		}
		s = s[i+1:]
		if s == "" {
			return true
		}
		if s[0] != ':' {
			return false
		}
	}
	_, port, ok := strings.Cut(s, ":")
	if !ok {
		return true
	}
	return strings.Trim(port, "0123456789") == ""
}

// schemeByte is a byte a URL scheme can be made of (RFC 3986, 3.1).
func schemeByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '+' || c == '-' || c == '.'
}

// endsAddress is a byte no address written in a sentence goes on past:
// space and control characters, double quotes and angle brackets.
func endsAddress(c byte) bool {
	return c <= ' ' || c == 0x7f || c == '"' || c == '`' || c == '<' || c == '>'
}

// anotherFollows reports whether s is a separator and then another address,
// as in a setting that lists several with nothing but commas between. Read
// as one, the first one's query hid the second whole, and a second with a
// password in it was written as it came.
func anotherFollows(s string) bool {
	if s[0] != ',' && s[0] != ';' && s[0] != '|' {
		return false
	}
	n := 1
	for n < len(s) && schemeByte(s[n]) {
		n++
	}
	return n > 1 && strings.HasPrefix(s[n:], "://")
}

// detailWithoutCredentials is d with WithoutCredentials applied to every
// value, leaving the caller's map alone.
func detailWithoutCredentials(d map[string]string) map[string]string {
	var out map[string]string
	for k, v := range d {
		clean := WithoutCredentials(v)
		if clean == v {
			continue
		}
		if out == nil {
			out = make(map[string]string, len(d))
			for k2, v2 := range d {
				out[k2] = v2
			}
		}
		out[k] = clean
	}
	if out == nil {
		return d
	}
	return out
}
