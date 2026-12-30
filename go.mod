module github.com/aertun/aertun

go 1.27

// The toolchain is the entire supply chain here.
//
// go.mod has no require block, so the standard library is the only
// dependency this program has — which makes the Go release it is built
// with the whole of what a vulnerability scanner has to look at. Pinned to
// a floor rather than left to whatever is installed: govulncheck found
// eight reachable standard-library vulnerabilities on 1.26.4, all fixed in
// 1.26.6, and a bare "go 1.27" reads as 1.27.0 to a scanner.
//
// This project was pinned to 1.24 until August 2026. Go 1.24 reached end
// of life on 10 February 2026 and receives no security patches at all, so
// every released binary carried 29 known standard-library CVEs with no
// path to a fix. That is the cost of the zero-dependency argument being
// true: there is one dependency, and it has to be current.
//
// 1.27.3 because govulncheck found GO-2026-6809 on 21 October 2026:
// crypto/x509 still trusted intermediate certificates known to be
// compromised, reachable through every outbound TLS connection this program
// makes (model calls, single sign-on, webhooks, federation), fixed in
// 1.27.3. 1.27.2 had fixed twelve found in 1.27.0, among them two in
// html/template, which renders every admin screen.
//
// 1.27.4 because govulncheck found GO-2026-6859 on 14 November 2026: an
// HTTP/1 server could be crashed through a race on a MaxBytesReader's
// header, reachable through every handler `aertun serve` mounts, fixed in
// 1.27.4.
//
// 1.27.5 because govulncheck found six in December 2026, in net/http, its
// HTTP/2, mime/multipart and encoding/json, each reachable from what
// `aertun serve` answers or reads (GO-2026-7037, 7038, 7039, 7049, 7051 and
// 7052), fixed in 1.27.5.
toolchain go1.27.5
