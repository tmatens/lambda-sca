package blindspot

import (
	"path"
	"strings"
)

// packedSuffixes are tar archives. Extraction opens zip-based archives
// (jars, wheels) but not these, and no runtime loads from one.
var packedSuffixes = []string{".tgz", ".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tbz2", ".txz"}

// detectPackedArchives reports a tar archive in which no cataloger
// identified a package: a Python sdist, a vendored tarball. Its content is
// not scanned. The confidence is possible because no runtime loads from a
// tar archive; it matters only if the function unpacks it at run time.
func detectPackedArchives(idx *fileIndex) ([]Finding, error) {
	var out []Finding
	for p := range idx.files {
		if idx.owned[p] || !isPacked(p) {
			continue
		}
		out = append(out, Finding{
			Kind: PackedArchive, SubKind: packedFormat(p), Path: p, Confidence: Possible,
			Signals:     []string{"tar-archive-not-opened"},
			Remediation: "Nothing inside this tar archive was scanned. No runtime loads from one, so if the function unpacks or installs it at run time, ship the content installed instead; otherwise remove it.",
		})
	}
	return out, nil
}

func isPacked(p string) bool {
	l := strings.ToLower(path.Base(p))
	for _, s := range packedSuffixes {
		if strings.HasSuffix(l, s) {
			return true
		}
	}
	return false
}

func packedFormat(p string) string {
	l := strings.ToLower(path.Base(p))
	for _, s := range []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"} {
		if strings.HasSuffix(l, s) {
			return strings.TrimPrefix(s, ".")
		}
	}
	return strings.TrimPrefix(path.Ext(l), ".")
}
