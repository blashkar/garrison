package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/blashkar/portcullis/engine"

	"github.com/blashkar/garrison/internal/strictjson"
)

// maxToolResponse caps a tool response the gateway reads to check. A hostile
// tool server can't make the gateway hold more than this per request.
const maxToolResponse = 4 << 20

type toolCallKey struct{}

// pendingCall is what screenToolResponse needs to know about the request.
type pendingCall struct {
	id     json.RawMessage
	method string
	st     *recordState
	// call is the call portcullis checked, when it runs, for screening the
	// result with the same context.
	call *engine.Call
	// taint, if set, taints the caller: portcullis found something in the
	// response.
	taint func()
	// seen, if set, records the emails and URLs in what the agent gets of
	// an untrusted result, for provenance (with holds), and returns what that
	// did to the store (seen.record).
	seen func(texts []string) string
}

// screenToolResponse reads a tool server's response whole and passes on only
// a JSON-RPC response it could check, re-encoded from its own decode, so
// what an agent reads is exactly what was checked. Anything else (too large,
// compressed, streamed, not JSON, ambiguous JSON) becomes an error the agent
// can read, never the original bytes. Taint was marked when the call was
// decided, whatever happens here.
func (g *Gateway) screenToolResponse(resp *http.Response) error {
	tc, _ := resp.Request.Context().Value(toolCallKey{}).(*pendingCall)
	if tc == nil {
		return replaceWithError(resp, nil, "", "garrison: tool response not inspected")
	}
	refuse := func(why string) error {
		tc.st.done = "tool response refused: " + why
		return replaceWithError(resp, tc.id, tc.method, "garrison: the tool's response was refused ("+why+")")
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return refuse("compressed")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxToolResponse+1))
	resp.Body.Close()
	if err != nil {
		return refuse("unreadable")
	}
	if len(body) > maxToolResponse {
		return refuse("too large")
	}
	// An accepted notification has no body to check.
	if (resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent) && len(body) == 0 {
		setBody(resp, nil)
		return nil
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch {
	case ct == "text/event-stream":
		return refuse("streamed")
	case ct != "application/json":
		return refuse("not JSON")
	}
	// Read only into a generic map, where "ID" and "id" stay two keys for
	// the gateway and the agent alike, so only exact duplicates are refused.
	if err := strictjson.CheckDuplicates(body); err != nil {
		return refuse("ambiguous JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var msg map[string]any
	if err := dec.Decode(&msg); err != nil {
		return refuse("not a single JSON-RPC response")
	}
	if g.cfg.Portcullis != nil {
		var why string
		switch {
		case tc.method == "tools/call" && tc.call != nil:
			why = g.screenResult(resp.Request.Context(), msg, tc)
		case tc.method == "tools/list":
			why = g.checkListing(resp.Request.Context(), msg, tc)
		}
		if why != "" {
			return refuse(why)
		}
	}
	if tc.seen != nil {
		// What the agent gets: after portcullis's redaction, so a value it
		// withheld was never where the agent found a destination.
		tc.st.seen = tc.seen(jsonStrings(msg, nil))
	}
	out, err := encodeJSON(msg)
	if err != nil {
		return refuse("not re-encodable")
	}
	setBody(resp, out)
	return nil
}

// replaceWithError makes resp a JSON-RPC answer saying why: a tool error
// result for tools/call (so the agent carries on with its task), a JSON-RPC
// error for anything else.
func replaceWithError(resp *http.Response, id json.RawMessage, method, text string) error {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	msg := map[string]any{"jsonrpc": "2.0", "id": id}
	if method == "tools/call" {
		msg["result"] = map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": text}}}
	} else {
		msg["error"] = map[string]any{"code": -32603, "message": text}
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	resp.StatusCode, resp.Status = http.StatusOK, "200 OK"
	resp.Header = http.Header{"Content-Type": {"application/json"}}
	setBody(resp, b)
	return nil
}

func setBody(resp *http.Response, b []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.TransferEncoding = nil
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
}
