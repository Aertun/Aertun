// SPDX-FileCopyrightText: 2026 Rashik Adhikari
// SPDX-License-Identifier: AGPL-3.0-only

package inverse

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ProtocolVersion is the MCP version the client asks for.
const ProtocolVersion = "2025-06-18"

// maxLine bounds one line a server writes.
const maxLine = 64 << 20

// Client speaks MCP over stdio to a server it started: enough to run an
// undo's calls, one at a time. A request the server makes of it is
// answered "method not found"; it offers nothing.
type Client struct {
	// Server is how the server named itself when the session began.
	Server string

	cmd   *exec.Cmd
	in    io.WriteCloser
	lines chan []byte
	errs  chan error
	next  int
	wait  time.Duration
}

// Start runs argv, with no shell, and initialises the session.
func Start(argv, env []string, wait time.Duration) (*Client, error) {
	if len(argv) == 0 {
		return nil, errors.New("no server command")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("the server would not start: %w", err)
	}
	c := &Client{cmd: cmd, in: in, lines: make(chan []byte, 16), errs: make(chan error, 1), wait: wait}
	go c.read(out)
	init, err := c.request("initialize", map[string]any{"protocolVersion": ProtocolVersion, "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "aertun-inverse", "version": "1"}})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("the server did not initialise: %w", err)
	}
	var info struct {
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if json.Unmarshal(init, &info) == nil && info.ServerInfo.Name != "" {
		c.Server = strings.TrimSpace(info.ServerInfo.Name + " " + info.ServerInfo.Version)
	}
	if err := c.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) read(r io.Reader) {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		var line []byte
		for {
			chunk, err := br.ReadSlice('\n')
			if len(line)+len(chunk) > maxLine {
				c.errs <- fmt.Errorf("the server wrote a line over %d bytes", maxLine)
				return
			}
			line = append(line, chunk...)
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if err != nil {
				if len(bytes.TrimSpace(line)) > 0 {
					c.lines <- line
				}
				c.errs <- err
				return
			}
			break
		}
		c.lines <- line
	}
}

func (c *Client) send(m map[string]any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = c.in.Write(append(b, '\n'))
	return err
}

// request sends one request and returns its result, or the error it was
// answered with.
func (c *Client) request(method string, params any) (json.RawMessage, error) {
	c.next++
	id := c.next
	if err := c.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
		return nil, err
	}
	deadline := time.NewTimer(c.wait)
	defer deadline.Stop()
	for {
		select {
		case <-deadline.C:
			return nil, fmt.Errorf("no answer to %s in %s", method, c.wait)
		case err := <-c.errs:
			return nil, fmt.Errorf("the server stopped before answering %s: %w", method, err)
		case line := <-c.lines:
			var m struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Result json.RawMessage `json:"result"`
				Error  *struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if json.Unmarshal(bytes.TrimSpace(line), &m) != nil {
				continue
			}
			if m.Method != "" {
				if len(m.ID) > 0 && string(m.ID) != "null" {
					// The server asks something of the client: it offers nothing.
					c.send(map[string]any{"jsonrpc": "2.0", "id": m.ID,
						"error": map[string]any{"code": -32601, "message": "method not found: this client offers no methods"}})
				}
				continue
			}
			if string(m.ID) != strconv.Itoa(id) {
				continue
			}
			if m.Error != nil {
				return nil, fmt.Errorf("%s was answered with error %d: %s", method, m.Error.Code, m.Error.Message)
			}
			return m.Result, nil
		}
	}
}

// CallTool calls one tool and returns its result: an error when the call
// failed, or the tool answered isError.
func (c *Client) CallTool(name string, args map[string]any) (json.RawMessage, error) {
	res, err := c.request("tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return nil, err
	}
	var r struct {
		IsError bool `json:"isError"`
	}
	if json.Unmarshal(res, &r) == nil && r.IsError {
		return res, fmt.Errorf("%s answered with an error", name)
	}
	return res, nil
}

// Close ends the session: the server's input closed, then the process
// waited for, and killed if it does not end.
func (c *Client) Close() error {
	c.in.Close()
	done := make(chan error, 1)
	go func() { done <- c.cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(c.wait):
		c.cmd.Process.Kill()
		return <-done
	}
}
