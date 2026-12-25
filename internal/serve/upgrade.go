package serve

import (
	"errors"
	"net/http"
	"strings"
)

// AsksToSwitch reports whether r asks to leave HTTP for another protocol on
// its connection: an Upgrade header, a Connection header naming "upgrade"
// (in any case, among any tokens), or the CONNECT method (a tunnel, or an
// HTTP/2 extended CONNECT). Garrison checks requests and responses; a
// switched connection would carry raw bytes it can't see, so such a request
// is refused, never forwarded.
func AsksToSwitch(r *http.Request) bool {
	if r.Method == http.MethodConnect || len(r.Header.Values("Upgrade")) > 0 {
		return true
	}
	for _, v := range r.Header.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

// ErrSwitchingProtocols is what RefuseSwitch returns for a 101 response.
var ErrSwitchingProtocols = errors.New("the upstream switched protocols, which isn't forwarded")

// RefuseSwitch is a ReverseProxy ModifyResponse that refuses a response
// switching protocols (101), so no upstream can turn a request into a raw
// tunnel. The proxy then answers with its error handler.
func RefuseSwitch(resp *http.Response) error {
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return ErrSwitchingProtocols
	}
	return nil
}
