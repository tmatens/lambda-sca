package blindspot

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"strings"
)

const maxBinaryBytes = 512 << 20

var (
	goBuildInfo    = []byte("\xff Go buildinf:")
	cargoAuditable = []byte(".dep-v0")
	pyinstaller    = []byte("MEI\x0c\x0b\x0a\x0b\x0e")
	nodeSEA        = []byte("NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1")
	reCargoPath    = regexp.MustCompile(`registry/src/[^/]+/([a-z0-9_-]+)-(\d+\.\d+\.\d+[\w.+-]*?)/src/`)
)

func detectBinaries(idx *fileIndex) ([]Finding, error) {
	var out []Finding
	for p := range idx.files {
		if idx.owned[p] || strings.HasSuffix(p, ".class") {
			continue
		}
		head, err := idx.read(p, 8)
		if err != nil {
			return nil, err
		}
		if !isNative(head) {
			continue
		}
		// An extension module of an unowned Python package is reported with
		// that package.
		if reExtABI.MatchString(p) {
			continue
		}
		body, err := idx.read(p, maxBinaryBytes)
		if err != nil {
			return nil, err
		}
		f := Finding{Kind: OpaqueBinary, Path: p, Confidence: High, Signals: []string{"native-code"}}
		switch {
		case bytes.Contains(body, goBuildInfo):
			continue // the cataloger reads Go build info
		case bytes.Contains(body, cargoAuditable):
			continue // the cataloger reads cargo-auditable data
		case bytes.Contains(body, nodeSEA):
			f.SubKind = "node-sea"
			f.Remediation = "A Node.js single executable embeds a bundle. Scan the bundle's lockfile instead."
			if js, ok := analyseJS(idx, p, body); ok {
				f.Recovered = js.Recovered
			}
		case bytes.Contains(body, pyinstaller):
			f.SubKind = "pyinstaller"
			f.Remediation = "A PyInstaller executable embeds its Python dependencies without metadata. Scan the requirements it was built from."
		case strings.Contains(p, ".so"):
			f.SubKind = "shared-library"
			f.Remediation = "A native library carries no package metadata. Record where it came from, or install it from a package that does."
		default:
			f.SubKind = "executable"
			f.Remediation = "A compiled executable carries no package metadata the scanner can read. Build Go with module support, or Rust with cargo-auditable, so dependencies are embedded."
			rec := newRecovery("cargo")
			for _, m := range reCargoPath.FindAllSubmatch(body, -1) {
				rec.add(string(m[1]), string(m[2]), "cargo-registry-path")
			}
			f.Recovered = rec.result()
		}
		out = append(out, f)
	}
	return out, nil
}

// isNative reports whether b starts like an ELF or Mach-O file.
func isNative(b []byte) bool {
	switch {
	case len(b) < 4:
		return false
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		return true
	case bytes.HasPrefix(b, []byte{0xcf, 0xfa, 0xed, 0xfe}), bytes.HasPrefix(b, []byte{0xce, 0xfa, 0xed, 0xfe}):
		return true
	case bytes.HasPrefix(b, []byte{0xca, 0xfe, 0xba, 0xbe}) && len(b) >= 8:
		// Mach-O fat binaries and Java class files share this magic. A fat
		// binary follows it with a small architecture count; a class file
		// with its version, whose major number is at least 45.
		return binary.BigEndian.Uint32(b[4:8]) < 45
	}
	return false
}
