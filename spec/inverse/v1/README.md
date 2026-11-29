# Inverse specs and the reversibility registry, version 1

Status: draft for implementation.

## 1. What it is for

Most MCP tools have no native undo. The only moment a call's prior state
exists is just before the call. An inverse spec says, for each of one
server's tools:
- how completely a call can be undone;
- what to read from the server just before a call, so that it can be;
- the calls that undo it.

A proxy in the call's path (`aertun proxy --inverses`) makes the reads and
keeps the resolved undo. A recall runs it. A drill (spec/drill/v1) proves
it on a canary.

## 2. The spec file

The file is one JSON object, read under spec/recall/v1 §2: members are
exact, and none may be named twice.

| Member | Value |
|---|---|
| `format` | `aertun/inverse/v1` |
| `target` | the server, a URI, as the proxy's `--target` names it |
| `tools` | an object: tool name to its entry |

Each entry has these members:
- `posture`: one of `unknown`, `irreversible`, `compensable`, `reversible`
  or `idempotent`, ranked in that order. `unknown` ranks lowest: a tool
  nobody has classified is worse than one known to be one-way.
- `degraded`: optional. The posture when a read fails or the undo cannot
  be resolved. If not given, it is `irreversible`. It may not rank above
  `posture`.
- `capture`: optional. The reads made before the call, each written as
  `{"as": NAME, "tool": TOOL, "args": {ARG: SOURCE}}`.
- `undo`: the calls that undo it, in order, each written as
  `{"tool": TOOL, "args": {ARG: SOURCE}}`. A `compensable` or `reversible`
  tool must name them. No other posture may.
- `residue`: what survives the undo. A `compensable` tool must name it.
- `observe`: optional. Reads a drill compares, where the captures do not
  show everything the call changes.
- `one_shot`: optional. The undo is never tried twice.
- `notes`: optional prose.

An `idempotent` tool changes nothing, and has nothing to capture.

## 3. Sources

A source names where an argument's value comes from:
- `call.P`: the call's own arguments;
- `result.P`: the call's result. Undo steps only, since the call has
  answered by then;
- `capture.NAME.P`: a read made before the call;
- `const:JSON`: a constant.

A result is read under three names:
- `structured`: its `structuredContent`;
- `text`: its first text content, as written;
- `json`: that text read as JSON, when it is JSON.

So `capture.prior.structured.content`, `result.json.id` and
`capture.prior.text` each say exactly how a value is read. A file whose
content happens to be JSON is still read as its text.

A path P is made of member names, or indexes into a list, separated by
`.`.

## 4. The registry index

A registry is a directory of specs, drill attestations and policies,
with a signed index:
- The index is a sealed file under spec/recall/v1 §2–§5. Its format and
  signing context are both `aertun/registry/v1`. Its predicate type is
  `https://aertun.github.io/registry/v1`. Its one subject is named
  `registry:` followed by the registry's name.
- The index has these members: `format`, `name` (a URI), `at`, `issuer`,
  and `entries`.
- Each entry has these members:
  - `kind`: `inverse`, `drill` or `policy`;
  - `path`: a plain relative path, slash-separated, with no `..` and no
    hidden name;
  - `sha256`: the file's SHA-256;
  - `target`, `tool` and `name`, where they apply.

A deployment that trusts the registry's key installs a file only when it
is the file the registry signed, and it reads as the kind the index says.
