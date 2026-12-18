package archive

import (
	"strings"
	"unicode/utf8"
)

// cleanName validates an entry name and returns it in canonical form: slash
// separated, relative, no trailing slash. It rejects anything that could name
// a location outside the destination or that different systems would read
// differently. os.Root is the backstop; this is the policy.
func cleanName(name string, l Limits) (string, error) {
	reject := func(reason string) (string, error) {
		return "", &UnsafeEntryError{Entry: name, Reason: reason}
	}
	switch {
	case name == "":
		return reject("empty name")
	case len(name) > l.MaxPathBytes:
		return reject("name too long")
	case !utf8.ValidString(name):
		return reject("name is not valid UTF-8")
	case strings.ContainsRune(name, 0):
		return reject("NUL byte in name")
	case strings.Contains(name, `\`):
		// A backslash is an ordinary character on Linux but a separator on
		// Windows; tools disagree, so the name is ambiguous.
		return reject("backslash in name")
	case strings.HasPrefix(name, "/"):
		return reject("absolute path")
	case len(name) >= 2 && name[1] == ':':
		return reject("drive letter")
	}
	trimmed := strings.TrimSuffix(name, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) > l.MaxPathComponents {
		return reject("too many path components")
	}
	for _, p := range parts {
		switch p {
		case "":
			return reject("empty path component")
		case ".", "..":
			return reject("relative path component")
		}
		for _, r := range p {
			if r < 0x20 || r == 0x7f {
				return reject("control character in name")
			}
		}
	}
	return trimmed, nil
}
