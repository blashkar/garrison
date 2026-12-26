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
//   - An address runs from each "@" left over its local part's characters (an
//     apostrophe counts between two word characters, as in o'brien) and right
//     over its domain's. It then loses the dots at either end, and Markdown
//     emphasis that opens before it and closes after it. A run with an empty
//     local part or a domain without a dot isn't an address.
//   - A URL starts at "http://" or "https://" not inside a word and runs to a
//     space, a character that can't be in a URL, or the "," or ";" before
//     another URL. It then loses a sentence's punctuation at its end, a
//     closing bracket with no opener inside it (so /w/F_(b) keeps its ")"),
//     and emphasis only when the same mark opens before it (so an ID ending
//     in "_" keeps it). A URL inside another one is part of it.

// maxReadings bounds the extra readings kept for one run of a read result:
// past it, the result's readings are incomplete.
const maxReadings = 16

// Readings returns the values of kind written in a result's text, for the
// store of values read: each value as a request's would be read (values),
// and its other readings (others), since there the safe mistake is to record
// too much. For an address: with and without emphasis, and what follows an
// apostrophe inside it. For a URL: before trimming, and every URL inside it.
// complete is false if some readings weren't kept.
func Readings(text string, kind registry.Kind) (values, others []string, complete bool) {
	if kind == registry.KindEmail {
		values, others = findEmails(text, true)
		return values, others, true
	}
	return findURLs(text, true)
}

// find returns the values of kind written in a request's text, each as one
// reading.
func find(text string, kind registry.Kind) []string {
	if kind == registry.KindEmail {
		emails, _ := findEmails(text, false)
		return emails
	}
	urls, _, _ := findURLs(text, false)
	return urls
}

func findEmails(text string, all bool) (out, others []string) {
	for i := 0; i < len(text); i++ {
		if text[i] != '@' {
			continue
		}
		start := i
		for start > 0 {
			r, size := utf8.DecodeLastRuneInString(text[:start])
			if r == '\'' {
				before, _ := utf8.DecodeLastRuneInString(text[:start-size])
				after, _ := utf8.DecodeRuneInString(text[start:])
				if start-size == 0 || start == i || !isWord(before) || !isWord(after) {
					break // a quote, not part of a name
				}
			} else if !inLocal(r) {
				break // an "@" also ends it, so each run is scanned once
			}
			start -= size
		}
		end := i + 1
		for end < len(text) {
			r, size := utf8.DecodeRuneInString(text[end:])
			if !inDomain(r) {
				break
			}
			end += size
		}
		local := strings.TrimLeft(text[start:i], ".")
		domain := strings.TrimRight(text[i+1:end], ".-")
		if local == "" || !strings.Contains(domain, ".") {
			continue // an "@" in prose, not an address
		}
		value := local
		if mark := local[:len(local)-len(strings.TrimLeft(local, "*_"))]; mark != "" &&
			strings.HasPrefix(text[i+1+len(domain):], mark) {
			value = local[len(mark):]
		}
		out = append(out, value+"@"+domain)
		if all {
			if value != local {
				others = append(others, local+"@"+domain)
			} else if bare := strings.TrimLeft(local, "*_"); bare != local && bare != "" {
				others = append(others, bare+"@"+domain) // emphasis that may not close
			}
			if j := strings.LastIndexByte(value, '\''); j >= 0 {
				others = append(others, value[j+1:]+"@"+domain)
			}
		}
	}
	return out, others
}

func findURLs(text string, all bool) (out, others []string, complete bool) {
	lower := asciiLower(text)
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
			if t := trimURL(run, ""); t != run {
				others = append(others, run)
			}
			// Every URL inside this one ends where it does: record those too.
			n := 0
			for j := i + 1; j < end; j++ {
				if hasScheme(lower[j:end]) {
					if r, _ := utf8.DecodeLastRuneInString(text[:j]); isWord(r) {
						continue
					}
					if n++; n > maxReadings {
						complete = false
						break
					}
					others = append(others, trimURL(text[j:end], ""))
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
