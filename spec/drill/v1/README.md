# The drill attestation, version 1

Status: draft for implementation. Test vectors, and checking in the
Python and TypeScript verifiers, come with the registry that publishes
attestations.

## 1. What it is for

An undo declared for an MCP tool is a claim until something has run it. A
drill runs it on a canary server:
1. the state is read;
2. the tool is called;
3. the state is read again;
4. the declared undo is run;
5. the state is read a third time.

The drill passes when the third reading equals the first. A call that
changes nothing the reads see proves nothing, and is reported as a no-op,
never as a pass.

The attestation is the drill's signed account. It names the tool's spec by
its digest, so an attestation proves only the spec it was made for: change
the spec and it is undrilled again.

## 2. The file

The file follows the recall certificate's conventions (spec/recall/v1 §2
to §5):
- every member is spelt exactly, and every required member is present;
- the format and the signing context are both `aertun/drill/v1`;
- the predicate type is `https://aertun.github.io/drill/v1`;
- the statement's one subject is named `drill:` + target + `#` + tool,
  and carries the SHA-256 of the predicate's RFC 8785 form.

## 3. The attestation

| Member | Value |
|---|---|
| `format` | `aertun/drill/v1` |
| `at` | when the drill ran |
| `fresh_until` | past this instant, a recall does not count the undo as drilled |
| `by` | who ran it |
| `issuer` | the party that signed it, a URI |
| `target` | the server, as the spec names it |
| `tool` | the tool drilled |
| `spec_sha256` | the SHA-256 of the tool's spec in RFC 8785 form, as the spec file holds it |
| `posture` | the posture the spec declares |
| `server` | optional: the name and version the server gave at initialisation |
| `result` | `pass`, `fail`, `no-op` or `not-drillable` |
| `why` | the reason, in words |
| `steps_run` | how many calls of the undo were run |

## 4. How a recall reads drills

A recall reads the latest drill of each tool's spec, skipping drills that
proved nothing (`no-op`, `not-drillable`).
- If that drill failed, the recall does not run the undo, and the action
  stands.
- If it passed, the certificate says when.
- If it passed but `fresh_until` is past, the certificate says that too.
- If there is no drill, the certificate says the undo was never drilled.

A drill can only take an undo away. It never upgrades a posture.
