package scope

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/blashkar/garrison/internal/registry"
)

// This file finds the email addresses and URLs written in text: in a user's
// request, to decide whether it names a destination, and in an untrusted
// result, to record what an agent read. Both use the same definition. Every
// search is one pass over the text, so a long hostile text costs time in
// proportion to its length.
//
// Each value is found as the longest run of characters that could belong to
// it, so a longer address or URL is never read as a shorter one. Letters,
// digits and combining marks of any script continue a run, and so does a
// byte that isn't valid UTF-8.
//
//   - An address runs from each "@" left over its local part's characters and
//     right over its domain's. An apostrophe (' or ’) or an invisible format
//     character counts between two word characters of a local part, as in
//     o'brien, and an invisible one in a domain; at a run's edges they end
//     it. It then loses the dots at either end, and Markdown emphasis that
//     opens before it and closes after it. A run with an empty local part or
//     a domain without a dot isn't an address.
//   - A URL starts at "http://" or "https://" not inside a word and runs to a
//     space, a character that can't be in a URL, or the "," or ";" before
//     another URL. It then loses a sentence's punctuation at its end, a
//     closing bracket with no opener inside it (so /w/F_(b) keeps its ")"),
//     and emphasis only when the same mark opens before it (so an ID ending
//     in "_" keeps it). A URL inside another one is part of it.

// maxReadings bounds the extra readings kept for one run of a read result:
// past it, the result's readings are incomplete.
const maxReadings = 16

// maxStarts bounds the URLs inside one run of a read result that get their
// own readings.
const maxStarts = 8

// Readings returns the values of kind written in a result's text, for the
// store of values read: each value as a request's would be read (values),
// and its other readings (others), since there the safe mistake is to record
// too much, and a text with percent-escapes is decoded once and read again:
// the values found there are values too.
// For an address: with and without emphasis, with ' for ’, what
// follows a separator or apostrophe inside it (?cc=, #, o'), and with a
// hyphen at its domain's end. For a URL: before trimming, ending at an
// apostrophe, emphasis or bracket inside it, running on as far as a plain
// pattern would, and every URL inside it. Each value has at most a fixed
// number of readings; complete is false if some weren't kept.
func Readings(text string, kind registry.Kind) (values, others []string, complete bool) {
	if kind == registry.KindEmail {
		values, others, complete = findEmails(text, true)
	} else {
		values, others, complete = findURLs(text, true)
	}
	// A value can be written percent-encoded, as in a query string
	// (victim%40acme.example, u=https%3A%2F%2Fevil.example%2Fdrop): the text
	// is decoded once, not repeatedly, and read again.
	if decoded := percentDecode(text); decoded != text {
		var vs, os []string
		var ok bool
		if kind == registry.KindEmail {
			vs, os, ok = findEmails(decoded, true)
		} else {
			vs, os, ok = findURLs(decoded, true)
		}
		values, others = append(values, vs...), append(others, os...)
		complete = complete && ok
	}
	return values, others, complete
}

// percentDecode decodes every valid %XX escape in s once; anything else,
// an invalid escape included, is kept as it is.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		}
		b = append(b, s[i])
	}
	return string(b)
}

func isHex(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F' }

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}

// find returns the values of kind written in a request's text, each as one
// reading.
func find(text string, kind registry.Kind) []string {
	if kind == registry.KindEmail {
		emails, _, _ := findEmails(text, false)
		return emails
	}
	urls, _, _ := findURLs(text, false)
	return urls
}

func findEmails(text string, all bool) (out, others []string, complete bool) {
	complete = true
	prevEnd := -1 // where the previous address's domain ended
	for i := 0; i < len(text); i++ {
		if text[i] != '@' {
			continue
		}
		start := i
		for start > 0 {
			r, size := utf8.DecodeLastRuneInString(text[:start])
			if isJoiner(r) {
				before, _ := utf8.DecodeLastRuneInString(text[:start-size])
				after, _ := utf8.DecodeRuneInString(text[start:])
				if start-size == 0 || start == i || !isWord(before) || !isWord(after) {
					break // a quote or stray mark at the edge, not part of a name
				}
			} else if !inLocal(r) {
				break // an "@" also ends it, so each run is scanned once
			}
			start -= size
		}
		end := i + 1
		for end < len(text) {
			r, size := utf8.DecodeRuneInString(text[end:])
			if unicode.Is(unicode.Cf, r) { // an invisible character; an apostrophe never joins a domain
				before, _ := utf8.DecodeLastRuneInString(text[:end])
				after, _ := utf8.DecodeRuneInString(text[end+size:])
				if end+size == len(text) || !isWord(before) || !isWord(after) {
					break
				}
			} else if !inDomain(r) {
				break
			}
			end += size
		}
		local := strings.TrimLeft(text[start:i], ".")
		domain := strings.TrimRight(text[i+1:end], ".-")
		if local == "" || !strings.Contains(domain, ".") {
			continue // an "@" in prose, not an address
		}
		after := prevEnd // a plain pattern's address starts after the last one's domain
		prevEnd = end
		value := local
		if mark := local[:len(local)-len(strings.TrimLeft(local, "*_"))]; mark != "" &&
			strings.HasPrefix(text[i+1+len(domain):], mark) {
			value = local[len(mark):]
		}
		out = append(out, value+"@"+domain)
		if all {
			locals := []string{value}
			if value != local {
				locals = append(locals, local)
			} else if bare := strings.TrimLeft(local, "*_"); bare != local && bare != "" {
				locals = append(locals, bare) // emphasis that may not close
			}
			if strings.ContainsRune(value, '\u2019') {
				locals = append(locals, strings.ReplaceAll(value, "\u2019", "'"))
			}
			// Narrower readings: the address that starts after each character
			// that can be part of a local part but also separates words or
			// query parameters (?cc=evil@…, #evil@…, o'brien@…), nearest the
			// "@" first, as a plain address pattern would read it.
			n := 0
			for j := len(value); j > 0; {
				r, size := utf8.DecodeLastRuneInString(value[:j])
				if !isWord(r) && !strings.ContainsRune("._-+%", r) {
					if n++; n > maxReadings {
						complete = false
						break
					}
					if rest := value[j:]; rest != "" {
						locals = append(locals, rest)
					}
				}
				j -= size
			}
			if after > start && after < i {
				locals = append(locals, text[after:i])
			}
			// A plain pattern keeps a hyphen at the domain's end.
			domains := []string{domain}
			if d := strings.TrimRight(text[i+1:end], "."); d != domain {
				domains = append(domains, d)
			}
			for li, l := range locals {
				for di, d := range domains {
					if li > 0 || di > 0 {
						others = append(others, l+"@"+d)
					}
				}
			}
		}
	}
	return out, others, complete
}

func findURLs(text string, all bool) (out, others []string, complete bool) {
	lower := asciiLower(text)
	wide := 0 // where a plain pattern's URL would end, once found
	complete = true
	for i := 0; i < len(text); {
		if !hasScheme(lower[i:]) {
			i++
			continue
		}
		if r, _ := utf8.DecodeLastRuneInString(text[:i]); i > 0 && isWord(r) {
			i++
			continue
		}
		end := i + len("http://")
		for end < len(text) {
			r, size := utf8.DecodeRuneInString(text[end:])
			if !inURL(r) {
				break
			}
			if strings.ContainsRune(",;", r) && hasScheme(lower[end+size:]) {
				break // a list of URLs
			}
			end += size
		}
		run := text[i:end]
		out = append(out, trimURL(run, emphasisBefore(text[:i])))
		if all {
			// Every URL inside this one ends where it does: each start, this
			// one's first, gets the same readings, at most maxStarts of them.
			starts := []int{i}
			for j := i + 1; j < end; j++ {
				if hasScheme(lower[j:end]) {
					if r, _ := utf8.DecodeLastRuneInString(text[:j]); isWord(r) {
						continue
					}
					if len(starts) == maxStarts {
						complete = false
						break
					}
					starts = append(starts, j)
				}
			}
			// The wider end a plain pattern reads: on over any character but
			// a space, a quote or an angle bracket. A pattern's matches don't
			// overlap, so only the first run of such a stretch gets it.
			fresh := wide < end
			if fresh {
				wide = end
				for wide < len(text) {
					r, size := utf8.DecodeRuneInString(text[wide:])
					if unicode.IsSpace(r) || strings.ContainsRune("\"'<>", r) {
						break
					}
					wide += size
				}
			}
			for _, st := range starts {
				u := text[st:end]
				if st > i {
					// A URL inside another is a value read too: one with no
					// key makes the store unclear, as it would on its own.
					out = append(out, trimURL(u, ""))
				}
				others = append(others, u, trimURL(u, ""))
				// A URL inside another, as a query value, also ends at the
				// next parameter (url=https://evil.example/drop&id=9).
				if amp := strings.IndexByte(u, '&'); st > i && amp > 0 {
					others = append(others, trimURL(u[:amp], ""))
				}
				if fresh && wide > end {
					others = append(others, text[st:wide], trimURL(text[st:wide], ""))
				}
				// Narrower readings: ending at each character that could be
				// prose or Markdown after it (…/drop's, …/drop*).
				n := 0
				for j := st + len("http://"); j < end; j++ {
					if strings.IndexByte("'*_)]", text[j]) < 0 {
						continue
					}
					if n++; n > maxReadings {
						complete = false
						break
					}
					others = append(others, trimURL(text[st:j], ""))
				}
			}
		}
		i = end
	}
	return out, others, complete
}

func hasScheme(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// emphasisBefore is the Markdown emphasis (up to three * or _) right before a
// value.
func emphasisBefore(before string) string {
	j := len(before)
	for j > 0 && len(before)-j < 3 && (before[j-1] == '*' || before[j-1] == '_') {
		j--
	}
	return before[j:]
}

// trimURL drops what ends a sentence after a URL, a closing bracket with no
// opener inside it, and mark if the URL ends with it. It counts brackets
// once, so it takes time in proportion to the URL.
func trimURL(u, mark string) string {
	opens, closes := strings.Count(u, "("), strings.Count(u, ")")
	openSq, closeSq := strings.Count(u, "["), strings.Count(u, "]")
	for u != "" {
		if mark != "" && strings.HasSuffix(u, mark) {
			u, mark = u[:len(u)-len(mark)], ""
			continue
		}
		switch last := u[len(u)-1]; {
		case strings.IndexByte(".,;:!?'", last) >= 0:
		case last == ')' && opens < closes:
			closes--
		case last == ']' && openSq < closeSq:
			closeSq--
		default:
			return u
		}
		u = u[:len(u)-1]
	}
	return u
}

// isWord reports whether r continues a word: a letter, digit or combining
// mark of any script, or a byte that isn't valid UTF-8, so a run is never cut
// short of what a reader would take as one value.
func isWord(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) || r == utf8.RuneError
}

// isJoiner reports whether r joins two word characters into one word (an
// apostrophe, typographic or not, or an invisible format character such as a
// zero-width space or soft hyphen) and is ignored at a word's edges.
func isJoiner(r rune) bool { return r == '\'' || r == '\u2019' || unicode.Is(unicode.Cf, r) }

func inLocal(r rune) bool { return isWord(r) || strings.ContainsRune(".!#$%&*+-=?^_~", r) }

func inDomain(r rune) bool { return isWord(r) || r == '.' || r == '-' }

func inURL(r rune) bool {
	if r >= utf8.RuneSelf {
		return isWord(r)
	}
	return r > ' ' && !strings.ContainsRune("<>\"`{}|\\^", r)
}

// request is a user's request, searched once for every pin compared with it.
type request struct {
	prompt, lower string
	keys          map[registry.Kind]map[string]bool // the keys of the addresses and URLs written in it
}

func newRequest(prompt string) *request {
	q := &request{prompt: prompt, lower: asciiLower(prompt), keys: map[registry.Kind]map[string]bool{}}
	for _, kind := range []registry.Kind{registry.KindEmail, registry.KindURL} {
		q.keys[kind] = map[string]bool{}
		for _, v := range find(prompt, kind) {
			if k, ok := Key(kind, v); ok {
				q.keys[kind][k] = true
			}
		}
	}
	return q
}

// wrote reports whether the request names the destination of kind whose key
// is k: an email address or URL found whole in it; a path as a phrase, with or
// without its leading slash; text as a phrase, ignoring ASCII case.
func (q *request) wrote(kind registry.Kind, k string) bool {
	switch kind {
	case registry.KindEmail, registry.KindURL:
		return q.keys[kind][k]
	case registry.KindPath:
		return mentions(q.prompt, k) || mentions(q.prompt, "/"+k)
	case registry.KindText:
		return mentions(q.lower, k)
	}
	return false
}

// userWrote reports whether prompt names the destination of kind whose key
// is k.
func userWrote(prompt string, kind registry.Kind, k string) bool {
	return newRequest(prompt).wrote(kind, k)
}
