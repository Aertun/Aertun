# The recall certificate, version 1

Status: draft for implementation. The test vectors in [`vectors/`](vectors)
are normative: where this text and a vector disagree, the vector is right,
and the text is corrected.

## 1. What it is for

A recall takes a grant of authority back, with every grant delegated from
it, and puts back what was done under it as far as anything on the
deployment can put it back. The certificate is the recall's signed
account:
- what was revoked;
- what was put back, from which snapshot, and the snapshot taken first
  that undoes the step itself;
- every action taken under the grant, each either put back or *standing*.

An action is standing when nothing the deployment holds can take it back:
a payment a gateway saw, a push, a request that sent data. The
certificate names these. It does not leave them out.

An auditor who trusts the signing key can check a certificate offline,
with no access to the deployment that made it.

## 2. Conventions

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and
RFC 8174.

All JSON in this format MUST be refused by a verifier if:
- it has an object with two members of the same name;
- a string has a lone surrogate;
- it is followed by anything but whitespace.

A verifier MUST also refuse any object with a member that is not defined
here, or whose name is not spelt exactly as here. It MUST refuse any
object that lacks a member defined here as required. These rules apply at
every level of the file, the envelope, the statement and the certificate.

An *integer* is a JSON number with no fraction whose magnitude is at most
2^53−1, the range I-JSON (RFC 7493 §2.2) allows; a verifier MUST refuse
any other where an integer is required.

An *instant* is an RFC 3339 time: `YYYY-MM-DDTHH:MM:SS`, an optional
fraction of one to nine digits, and `Z` or an offset `±HH:MM`, each field
in its range. A verifier MUST refuse any other writing where an instant is
required.

## 3. The file

A certificate file is one JSON object with two required members:
- `format`: the string `aertun/recall/v1`;
- `envelope`: a DSSE envelope, as defined in §4.

## 4. The envelope and its signatures

The envelope is a DSSE envelope with three required members:
- `payloadType`: `application/vnd.in-toto+json`;
- `payload`: the statement (§5), base64 with padding (RFC 4648 §4);
- `signatures`: an array of objects, each with exactly two members,
  `keyid` and `sig`. `sig` is base64.

A certificate is signed with a *dual key*: an Ed25519 key and an ML-DSA-65
key (FIPS 204), published together as a JSON object with the members
`ed25519` and `mldsa_65`, each the raw public key in base64.

The key's identifier in this format is the first 16 hexadecimal
characters of SHA-256 over the concatenation of:
1. the context string `aertun/recall/v1`;
2. a zero byte;
3. the raw Ed25519 public key;
4. a zero byte;
5. the raw ML-DSA-65 public key.

Both halves sign the DSSE pre-authentication encoding of the payload:

    "DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload

Here `LEN` is the decimal byte length, and `payload` is the decoded
statement.
- The Ed25519 signature (RFC 8032) is over those bytes. Its `keyid` is the
  key's identifier followed by `:ed25519`.
- The ML-DSA-65 signature is over those bytes with the context string
  `aertun/recall/v1` (FIPS 204 §5.2). Its `keyid` is the key's identifier
  followed by `:mldsa65`.

A verifier holding a trusted dual key MUST find exactly one signature with
each of the two key ids, and MUST verify both. A certificate that carries
only one of them MUST be refused: the other half is the one that survives
if either algorithm is broken. Signatures with other key ids are
countersignatures, and a verifier ignores them.

The context makes a recall's signature good for nothing else. The same key
signs other documents in other contexts, and a statement signed in one of
those contexts is not a recall certificate.

## 5. The statement

The payload is an in-toto Statement, version 1. It is an object with four
required members:
- `_type`: `https://in-toto.io/Statement/v1`;
- `subject`: an array of exactly one object, with the members `name` and
  `digest`.
  - `name` is `recall:` followed by the certificate's `node`.
  - `digest` is an object with exactly one member, `sha256`. Its value is
    the lower-case hexadecimal SHA-256 of the RFC 8785 canonical form of
    the `predicate`, exactly as the payload carries it.
- `predicateType`: `https://aertun.github.io/recall/v1`;
- `predicate`: the certificate (§6).

## 6. The certificate

The certificate is an object. Its members, all required unless marked
optional:

| Member | Value |
|---|---|
| `format` | `aertun/recall/v1` |
| `at` | the instant the recall was carried out |
| `by` | who carried it out |
| `issuer` | the party that signed it, a URI |
| `why` | why the grant was recalled |
| `node` | the grant recalled, as the lineage index names it: `agent:NAME`, `session:AGENT/ID`, `run:AGENT/ID`, `token:ID`, `consent:ID` or `person:WHO` |
| `subtree` | an array of the node and every node delegated from it |
| `revoke` | an array of revocations |
| `undo` | an array of undo steps |
| `actions` | an array of actions |
| `note` | optional: a sentence the reader must see, such as the effect of restoring a whole tree |

A **revocation** has the members:
- `node`;
- `kind`: `agent`, `consent` or `token`;
- `done`: a boolean;
- `detail`: optional, what happened.

An **undo step** is one of three kinds:
- `tree` restores a directory from a snapshot taken before the grant's
  first change in it;
- `files` restores named files from a snapshot;
- `inverse` runs the undo declared for one call to an MCP server. The
  call is named by the proxy's journal entry for it, which holds the undo
  with its arguments resolved, and the server is reached by the recall.

It has the members:
- `snapshot`: the snapshot restored, or, for `inverse`, the journal entry;
- `digest`: the digest the audit log held for that record;
- `kind`: `tree`, `files` or `inverse`;
- `root`: the directory it covers, or, for `inverse`, the server, a URI;
- `at`: the instant it puts back, or, for `inverse`, the call's;
- `paths`: optional, an array: the files it restores (`files`), or the
  tools its undo calls, in order (`inverse`);
- `why`;
- `done`: a boolean, true only when the step restored everything, or ran
  every call of its undo, without a problem;
- `before`: optional, the snapshot taken first, which undoes this step;
- `restored` and `removed`: counts of files, or for `inverse`, of the
  undo's calls that were run, and zero;
- `problems`: optional, an array of strings.

An **action** has the members:
- `index`: its position in the deployment's receipt log;
- `at`;
- `issuer`: the party whose receipt it is;
- `vantage`: `agent`, `gateway`, `target` or `sandbox`;
- `tool`;
- `target`;
- `outcome`: optional;
- `covered`: a boolean, true when this recall put back what the action
  changed;
- `why`: the reason it is covered or standing.

An empty array is written `[]`.

## 7. Verifying

A verifier, given a certificate file and a trusted dual key:
1. parses the file under §2, and checks `format`;
2. checks the envelope's two signatures under §4, and decodes the payload;
3. parses the statement under §2, and checks `_type` and `predicateType`;
4. parses the certificate under §2 and §6, and checks its `format`;
5. computes the SHA-256 of the RFC 8785 canonical form of the predicate,
   and checks that the one subject is named `recall:` followed by the
   certificate's `node` and carries that digest.

A certificate that passes is reported with at least:
- its issuer, node, instant and who carried it out;
- the number of revocations, and of undo steps done;
- the number of standing actions.

## 8. What a certificate does not prove

A certificate says what the signer's deployment did and saw. It does not
prove the following:
- That the actions it lists were all the actions taken under the grant.
  An action no party receipted is not in the receipt log. The protocol's
  reconciliation (spec/aep/v1) is what finds a party that did not report.
- That a restored tree still holds what it held at the restore. A tree
  restore also reverts any change someone else made there after the
  snapshot, and the `note` says so. Each step's `before` snapshot is what
  puts such a change back.
- That anything standing was harmless. A standing action is one this
  recall did not take back, nothing more.
