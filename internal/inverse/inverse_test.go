// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package inverse

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aertun/aertun/internal/pack"
)

const filesSpec = `{"format":"aertun/inverse/v1","target":"https://files.example/mcp","tools":{
 "write_file":{"posture":"reversible",
   "capture":[{"as":"prior","tool":"read_file","args":{"path":"call.path"}}],
   "undo":[{"tool":"write_file","args":{"path":"call.path","content":"capture.prior.text"}}]},
 "create_ticket":{"posture":"compensable","residue":"the ticket's number is used, and watchers were told",
   "undo":[{"tool":"close_ticket","args":{"id":"result.json.id","reason":"const:\"recalled\""}}]},
 "read_file":{"posture":"idempotent"},
 "send_email":{"posture":"irreversible"}}}`

func TestASpecIsReadStrictlyAndMustBeCoherent(t *testing.T) {
	s, err := Parse([]byte(filesSpec))
	if err != nil || len(s.Tools) != 4 || s.Tools["write_file"].Posture != Reversible {
		t.Fatalf("%+v %v", s, err)
	}
	for doc, want := range map[string]string{
		`{"format":"aertun/inverse/v1","target":"t","tools":{"x":{"posture":"reversible"}}}`:                                                                                            "names its undo",
		`{"format":"aertun/inverse/v1","target":"t","tools":{"x":{"posture":"compensable","undo":[{"tool":"y","args":{}}]}}}`:                                                           "residue",
		`{"format":"aertun/inverse/v1","target":"t","tools":{"x":{"posture":"irreversible","undo":[{"tool":"y","args":{}}]}}}`:                                                          "no undo",
		`{"format":"aertun/inverse/v1","target":"t","tools":{"x":{"posture":"maybe"}}}`:                                                                                                 "not one of",
		`{"format":"aertun/inverse/v1","target":"t","tools":{"x":{"posture":"irreversible","degraded":"reversible"}}}`:                                                                  "more recoverable",
		`{"format":"aertun/inverse/v1","target":"t","tools":{"x":{"posture":"idempotent","capture":[{"as":"a","tool":"r","args":{}}]}}}`:                                                "nothing to capture",
		`{"format":"aertun/inverse/v1","target":"t","tools":{"x":{"posture":"reversible","capture":[{"as":"a","tool":"r","args":{"p":"result.id"}}],"undo":[{"tool":"y","args":{}}]}}}`: "no result",
		`{"format":"aertun/inverse/v1","target":"t","tools":{"x":{"posture":"reversible","undo":[{"tool":"y","args":{"p":"capture.nope.x"}}]}}}`:                                        "names no capture",
		`{"format":"aertun/inverse/v1","target":"t","tools":{"x":{"posture":"reversible","undo":[{"tool":"y","args":{"p":"env.HOME"}}]}}}`:                                              "is not call.PATH",
		`{"format":"aertun/inverse/v1","target":"t","tools":{"x":{"Posture":"idempotent"}}}`:                                                                                            `"Posture"`,
		`{"format":"aertun/inverse/v0","target":"t","tools":{"x":{"posture":"idempotent"}}}`:                                                                                            "not aertun/inverse/v1",
	} {
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", doc, err, want)
		}
	}
}

func TestAnUndoIsResolvedFromTheCallItsResultAndItsCaptures(t *testing.T) {
	s, _ := Parse([]byte(filesSpec))
	v := Values{Call: map[string]any{"path": "/srv/a.txt", "content": "new"},
		Captures: map[string]any{"prior": map[string]any{"text": "old"}}}
	steps, missing := s.Tools["write_file"].Plan(v)
	if len(missing) != 0 || len(steps) != 1 || steps[0].Args["path"] != "/srv/a.txt" || steps[0].Args["content"] != "old" {
		t.Fatalf("%+v %v", steps, missing)
	}
	res, _ := ResultValue(json.RawMessage(`{"content":[{"type":"text","text":"{\"id\":\"T-7\"}"}]}`))
	steps, _ = s.Tools["create_ticket"].Plan(Values{Result: res})
	if steps[0].Args["id"] != "T-7" || steps[0].Args["reason"] != "recalled" {
		t.Fatalf("%+v", steps)
	}
	// A capture that was not made leaves the undo unresolved, and the call
	// degraded.
	if steps, missing := s.Tools["write_file"].Plan(Values{Call: v.Call}); steps != nil || len(missing) == 0 {
		t.Fatalf("%+v %v", steps, missing)
	}
	if p := s.Tools["write_file"].Effective(true, false); p != Irreversible {
		t.Fatalf("degraded to %s", p)
	}
	if _, err := ResultValue(json.RawMessage(`{"content":[],"isError":true}`)); err == nil {
		t.Fatal("an error result had a value")
	}
	st, _ := ResultValue(json.RawMessage(`{"structuredContent":{"n":[1,2]},"content":[{"type":"text","text":"x"}]}`))
	if n, _ := (Values{Result: st}).Resolve("result.structured.n.1"); n != float64(2) {
		t.Fatalf("%v", n)
	}
	// A file whose content is JSON is still its text.
	f, _ := ResultValue(json.RawMessage(`{"content":[{"type":"text","text":"{\"name\":\"pkg\"}"}]}`))
	if txt, _ := (Values{Result: f}).Resolve("result.text"); txt != `{"name":"pkg"}` {
		t.Fatalf("%v", txt)
	}
}

// TestMain is also a tiny MCP server over files in INVERSE_TEST_DIR, for
// the client's test: read_file, write_file, and a request of its own to
// the client before each answer.
func TestMain(m *testing.M) {
	if dir := os.Getenv("INVERSE_TEST_DIR"); dir != "" {
		os.Exit(filesServer(dir, os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}

func filesServer(dir string, in io.Reader, out io.Writer) int {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string            `json:"name"`
				Args map[string]string `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil || m.ID == nil {
			continue
		}
		var result any
		switch m.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": ProtocolVersion, "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "files-test", "version": "1"}}
		case "tools/call":
			// It asks the client something first, as a server may.
			io.WriteString(out, `{"jsonrpc":"2.0","id":"s1","method":"roots/list"}`+"\n")
			p := filepath.Join(dir, filepath.Base(m.Params.Args["path"]))
			switch m.Params.Name {
			case "read_file":
				b, err := os.ReadFile(p)
				if err != nil {
					result = map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": err.Error()}}}
				} else {
					result = map[string]any{"structuredContent": map[string]any{"content": string(b)}}
				}
			case "write_file":
				os.WriteFile(p, []byte(m.Params.Args["content"]), 0o644)
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "written"}}}
			default:
				result = map[string]any{"isError": true, "content": []any{}}
			}
		default:
			result = map[string]any{}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
		if _, err := out.Write(append(b, '\n')); err != nil {
			return 1
		}
	}
	return 0
}

func TestTheClientRunsAnUndoAgainstARealServer(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("old"), 0o644)
	self, _ := os.Executable()
	c, err := Start([]string{self, "-test.run=^$"}, append(os.Environ(), "INVERSE_TEST_DIR="+dir), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	res, err := c.CallTool("read_file", map[string]any{"path": "a.txt"})
	if err != nil {
		t.Fatal(err)
	}
	v, _ := ResultValue(res)
	if c, _ := (Values{Result: v}).Resolve("result.structured.content"); c != "old" {
		t.Fatalf("%v", v)
	}
	if _, err := c.CallTool("write_file", map[string]any{"path": "a.txt", "content": "new"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(b) != "new" {
		t.Fatalf("%q", b)
	}
	if _, err := c.CallTool("nope", nil); err == nil {
		t.Fatal("an error result was not an error")
	}
}

// The example shipped for the official filesystem server reads, and says
// what was measured: a write is compensable (its time, and bytes that are
// not text, do not come back), a move reversible, and what leaves a file
// behind that no tool of the server's removes is irreversible.
func TestTheShippedFilesystemSpecReads(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "integrations", "mcp-proxy", "filesystem-inverses.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	for tool, want := range map[string]Posture{"write_file": Compensable, "move_file": Reversible,
		"copy_file": Irreversible, "create_directory": Irreversible, "read_text_file": Idempotent} {
		if s.Tools[tool].Posture != want {
			t.Errorf("%s: %s", tool, s.Tools[tool].Posture)
		}
	}
}

// filesClient is a session with the test's file server over dir.
func filesClient(t *testing.T, dir string) *Client {
	t.Helper()
	self, _ := os.Executable()
	c, err := Start([]string{self, "-test.run=^$"}, append(os.Environ(), "INVERSE_TEST_DIR="+dir), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

const drillSpec = `{"format":"aertun/inverse/v1","target":"https://files.test/","tools":{
 "write_file":{"posture":"reversible",
   "capture":[{"as":"prior","tool":"read_file","args":{"path":"call.path"}}],
   "undo":[{"tool":"write_file","args":{"path":"call.path","content":"capture.prior.structured.content"}}]},
 "write_wrong":{"posture":"reversible",
   "capture":[{"as":"prior","tool":"read_file","args":{"path":"call.path"}}],
   "undo":[{"tool":"write_file","args":{"path":"call.path","content":"const:\"not what it was\""}}]},
 "send":{"posture":"irreversible"}}}`

// A drill passes an undo that puts the state back, fails one that does
// not, calls a canary the call does not change a no-op, and has nothing
// to prove of an irreversible tool. Its attestation verifies, names the
// spec it proved, and not under another key.
func TestADrillProvesAnUndoOnACanary(t *testing.T) {
	s, err := Parse([]byte(drillSpec))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "canary.txt"), []byte("canary"), 0o644)
	c := filesClient(t, dir)
	if c.Server != "files-test 1" {
		t.Fatalf("the server named itself %q", c.Server)
	}
	r := Drill(c, "write_file", s.Tools["write_file"], map[string]any{"path": "canary.txt", "content": "drilled"})
	if r.Result != DrillPass || r.StepsRun != 1 {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "canary.txt")); string(b) != "canary" {
		t.Fatalf("the canary is left %q", b)
	}
	// write_wrong's call is a write the server knows as write_file: its
	// spec's undo writes the wrong content back.
	wrong := s.Tools["write_wrong"]
	if r := Drill(c, "write_file", wrong, map[string]any{"path": "canary.txt", "content": "drilled"}); r.Result != DrillFail {
		t.Fatalf("a wrong undo: %+v", r)
	}
	os.WriteFile(filepath.Join(dir, "canary.txt"), []byte("canary"), 0o644)
	if r := Drill(c, "write_file", s.Tools["write_file"], map[string]any{"path": "canary.txt", "content": "canary"}); r.Result != DrillNoOp {
		t.Fatalf("a canary the call does not change: %+v", r)
	}
	if r := Drill(c, "send", s.Tools["send"], nil); r.Result != DrillNotDrillable {
		t.Fatalf("%+v", r)
	}

	k, _ := pack.GenerateKey()
	a := Attestation{At: time.Now().UTC(), FreshUntil: time.Now().Add(720 * time.Hour).UTC(), By: "dana", Issuer: "https://aertun.test",
		Target: s.Target, Tool: "write_file", Spec: s.Tools["write_file"].Digest(), Posture: Reversible, Server: c.Server,
		DrillResult: DrillResult{Result: DrillPass, Why: "x", StepsRun: 1}}
	b, err := SealDrill(a, k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyDrill(b, k.PublicKey())
	if err != nil || got.Spec != s.Tools["write_file"].Digest() || got.Result != DrillPass {
		t.Fatalf("%+v %v", got, err)
	}
	other, _ := pack.GenerateKey()
	if _, err := VerifyDrill(b, other.PublicKey()); err == nil {
		t.Fatal("verified under another key")
	}
}
