# ADR-0010: Destinations compare by kind, and ambiguous forms are refused

- **Status:** accepted
- **Date:** 2026-12-25

## Context

The sink rule (I6) lets a call from a tainted context through only if every destination it names is pinned by the task's token. That rests on one comparison: is the value in the call the destination the user named? The gateway made it with one normalizer for every argument, which lowercased whole values with Unicode case mapping and trimmed space and slashes. The value forwarded was always the original. So two different destinations could compare equal:

- `dana@fİrm.example` (a dotted capital I) lowercased to `dana@firm.example` and matched its pin, while the address the mail went to was another domain;
- a URL's path was lowercased, so a pin on `/AbC` allowed `/abc`, a different resource;
- the kind of a value was guessed from the argument's name (`to`, `url`, `path`), so a tool whose destination was called `recipient` or `webhook` got the generic rule.

The same comparison decides whether the request names a value, whether a value is the user's own address or a contact's, whether a person already denied it, and whether it was read in an untrusted result.

## Decision

Each sink destination declares its kind in the registry: `email`, `url`, `path` or `text` (`destinations: {to: email}`). The registry refuses a destination with no kind or an unknown one.

`scope.Key(kind, value)` is the only comparison. Two values are the same destination when their keys are equal. The key folds only what can't change where the value goes, and any form that two parsers might read differently gets no key. A value with no key is never pinned and matches nothing: a clean call goes through as before, and a tainted one is refused, or held when holds are on.

- **Every kind:** no control characters or line breaks anywhere, and no space at either end, since the original is what's forwarded.
- **email:** exactly one bare address, as Go's `net/mail` writes it back: no display name, comment or quoted local part. ASCII letters compare ignoring case, in the local part as well as the domain.
- **A domain with any non-ASCII character** is compared exactly, as part of the whole address. IDNA mapping changes more than case (it maps fullwidth letters, for example), and the tool might resolve it differently.
- **url:** an absolute `http` or `https` URL. The scheme and host compare ignoring ASCII case, and a default port is dropped. The path, query and fragment compare exactly, as written: no case folding and no percent-decoding. An empty path is `/`, and a trailing dot on a host makes a different host. Refused:
  - userinfo, backslashes and spaces;
  - a percent-encoded or non-ASCII host;
  - an IP address in any form but canonical dotted quad or bracketed IPv6. A host whose last label is a number is read as IPv4, so `2130706433`, `0177.0.0.1` and `0x7f.1` are refused;
  - `.` or `..` path segments, encoded or not.
- **path:** exact and case-sensitive, ignoring one leading `/`. Refused: backslashes, and empty, `.` or `..` segments.
- **text** (a search query): ASCII letters compare ignoring case; otherwise exact. The query goes to the same provider whatever its case.

**Does the request name it?** An email address or URL is one token. The request is split at spaces, and each token loses the punctuation around it:
- opening brackets and quotes before it;
- after it, a sentence's punctuation, and a closing bracket or quote only when its opener was stripped, so a URL ending in `)` keeps it.

A token whose key equals the pin's names it. A path or text, which can hold spaces, is a phrase found with the existing whole-token boundaries. The user's own addresses go in every email destination of a chosen sink, whatever the argument is called.

**Everywhere else:** pins, holds' "denied before", the "yours" and "contact" labels, and the store of values read in untrusted results all compare by key. A value read in a result that has no key isn't recorded.

## Alternatives considered

- **Fixing the one character.** The class is Unicode case mapping applied to identifiers; another character would follow.
- **NFKC or confusable folding.** It maps distinct destinations together, the opposite of what the rule needs. Confusable characters stay a display problem, flagged on a hold.
- **IDNA (UTS-46) for domains and hosts.** Its mapping covers more than case, and it would be one more parser to agree with the tool's. Exact comparison costs only non-ASCII domains written two ways.
- **Cleaning URLs:** resolving dot segments, decoding escapes, or dropping a trailing slash. Each risks matching a value the server resolves differently. Refusing costs only unusual URLs.

## Consequences

- **Email local parts compare ignoring ASCII case,** though RFC 5321 lets a server treat them as case-sensitive, so `Bob@` and `bob@` could be different mailboxes. The pinned domain bounds this: a pin on `bob@acme.example` can be met only at `acme.example`.
- **URL paths and queries are case-sensitive, and a trailing slash counts.** A user who writes `/Pricing` and an agent that fetches `/pricing/` now differ. From a tainted context, the call is refused or held.
- **Unusual forms are refused, not guessed:** a URL with userinfo or dot segments, an address with a display name, a non-canonical IP address. From a clean context they go through as before; from a tainted one they can't be pinned.
- **A registry must declare a kind for each destination.** A catalog without kinds no longer loads.
