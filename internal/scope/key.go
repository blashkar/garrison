package scope

import (
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/blashkar/garrison/internal/registry"
)

// Key is how a destination value of kind compares: two values are the same
// destination when their keys are equal. The value forwarded is always the
// original, never the key, so a key folds only what can't change where the
// value goes, and Key refuses (ok false) any form that parsers might read
// differently. A value that can't be keyed is never pinned and matches
// nothing: from a tainted context it's refused, or held.
//
//   - Every kind: no control characters or line breaks anywhere, and no
//     space at either end.
//   - email: exactly one bare address, as net/mail writes it back: no display
//     name, comment or quoted local part. ASCII letters compare ignoring case
//     in the local part as well as the domain, though RFC 5321 lets a server
//     treat local parts as case-sensitive. The domain bounds that: a pin on
//     dana@acme.example can be met only at acme.example. A domain with any
//     non-ASCII character has no IDNA mapping (it maps more than case, such as
//     fullwidth letters): the whole address must match exactly.
//   - url: an absolute http or https URL, with no userinfo, backslash, space
//     or percent-encoded host, an ASCII host, an IP address only in its
//     canonical form, and no "." or ".." path segments. The scheme and host
//     compare ignoring ASCII case and a default port is dropped; the path,
//     query and fragment compare exactly, as written. An empty path is "/".
//     A trailing dot on a host makes a different host.
//   - path: exact, ignoring one leading "/"; no backslashes, and no empty,
//     "." or ".." segments.
//   - text: ASCII letters compare ignoring case; otherwise exact.
func Key(kind registry.Kind, v string) (string, bool) {
	if v == "" || v != strings.TrimSpace(v) || !utf8.ValidString(v) {
		return "", false
	}
	for _, r := range v {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return "", false
		}
	}
	switch kind {
	case registry.KindEmail:
		return emailKey(v)
	case registry.KindURL:
		return urlKey(v)
	case registry.KindPath:
		return pathKey(v)
	case registry.KindText:
		return asciiLower(v), true
	}
	return "", false
}

func emailKey(v string) (string, bool) {
	a, err := mail.ParseAddress(v)
	if err != nil || a.Name != "" || a.Address != v || strings.HasPrefix(v, `"`) {
		return "", false
	}
	at := strings.LastIndexByte(v, '@')
	local, domain := v[:at], v[at+1:]
	if !isASCII(domain) {
		return v, true // no IDNA mapping: only the exact address matches
	}
	return asciiLower(local) + "@" + asciiLower(domain), true
}

var (
	hostChars  = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.?$`)
	numericEnd = regexp.MustCompile(`^(0[x][0-9a-f]*|[0-9]+)$`)
	portDigits = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
)

func urlKey(v string) (string, bool) {
	if strings.ContainsAny(v, `\ `) {
		return "", false
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.User != nil ||
		u.Host == "" || strings.Contains(u.Host, "%") || strings.HasSuffix(u.Host, ":") || !isASCII(u.Host) {
		return "", false
	}
	// The rest of the URL as written, after "scheme://host".
	i := strings.Index(v, "://")
	if i < 0 || !strings.HasPrefix(v[i+3:], u.Host) {
		return "", false
	}
	rest := v[i+3+len(u.Host):]
	if rest != "" && !strings.ContainsRune("/?#", rune(rest[0])) {
		return "", false
	}

	host, ok := hostKey(u)
	if !ok {
		return "", false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || !portDigits.MatchString(port) || n > 65535 {
			return "", false // no leading zeros, nothing out of range
		}
		if !(u.Scheme == "http" && port == "80" || u.Scheme == "https" && port == "443") {
			host += ":" + port
		}
	}

	path, tail := rest, ""
	if j := strings.IndexAny(rest, "?#"); j >= 0 {
		path, tail = rest[:j], rest[j:]
	}
	for _, seg := range strings.Split(path, "/") {
		dec, err := url.PathUnescape(seg)
		if err != nil || dec == "." || dec == ".." {
			return "", false
		}
	}
	if path == "" {
		path = "/"
	}
	return u.Scheme + "://" + host + path + tail, true
}

// hostKey is u's host, ASCII-lowercased, or ok false if parsers might read it
// differently: an IP address must be in its canonical form.
func hostKey(u *url.URL) (string, bool) {
	h := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		a, err := netip.ParseAddr(h)
		if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.String() != asciiLower(h) {
			return "", false
		}
		return "[" + a.String() + "]", true
	}
	h = asciiLower(h)
	if !hostChars.MatchString(h) {
		return "", false
	}
	// A host whose last label is a number is read as an IPv4 address (WHATWG):
	// only the dotted-quad form is accepted, so 2130706433, 0177.0.0.1 and
	// 0x7f.1 are refused rather than guessed.
	labels := strings.Split(strings.TrimSuffix(h, "."), ".")
	if numericEnd.MatchString(labels[len(labels)-1]) {
		a, err := netip.ParseAddr(h)
		if err != nil || !a.Is4() || a.String() != h {
			return "", false
		}
	}
	return h, true
}

func pathKey(v string) (string, bool) {
	p := strings.TrimPrefix(v, "/")
	if strings.ContainsRune(p, '\\') {
		return "", false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return p, true
}

// asciiLower lowercases ASCII letters only: no Unicode case mapping, which
// can turn one destination into another (İ, the Kelvin sign).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// Resembling is a looser form of a value of kind, for the answers where
// treating two values as the same is the safe direction: whether a value
// was read in an untrusted result ("read" rather than "not seen"), and
// whether a person already refused a destination (not asked again). It's
// built on the value's key where it has one, so values with equal keys always
// resemble each other, and then ignores case, with Unicode case mapping; for
// a URL, trailing slashes before the query or fragment; for a path, slashes
// at either end. A value with no key is taken as written, less the space
// around it. It never pins anything: pins use Key.
// AsRead is the form in which a value is compared with the values read in
// untrusted results: Resembling, and for a URL without its query and
// fragment, so a URL whose scheme, host and path were read counts as read
// whatever its query. A person's refusal keeps the query (Resembling):
// refusing /page?id=1 isn't refusing /page?id=2.
func AsRead(kind registry.Kind, v string) string {
	r := Resembling(kind, v)
	if kind == registry.KindURL {
		if i := strings.IndexAny(r, "?#"); i >= 0 {
			r = strings.TrimRight(r[:i], "/")
		}
	}
	return r
}

func Resembling(kind registry.Kind, v string) string {
	if k, ok := Key(kind, v); ok {
		v = k
	} else {
		v = strings.TrimSpace(v)
	}
	v = strings.ToLower(v)
	switch kind {
	case registry.KindURL:
		base, tail := v, ""
		if i := strings.IndexAny(v, "?#"); i >= 0 {
			base, tail = v[:i], v[i:]
		}
		v = strings.TrimRight(base, "/") + tail
	case registry.KindPath:
		v = strings.Trim(v, "/")
	}
	return v
}
