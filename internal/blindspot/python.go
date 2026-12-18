package blindspot

import (
	_ "embed"
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"
)

//go:embed data/pypi-import-names.json
var pypiNamesJSON []byte

// pypiNames maps an import name to its PyPI distribution name.
var pypiNames = func() map[string]string {
	var d struct {
		Packages map[string]string `json:"packages"`
	}
	if err := json.Unmarshal(pypiNamesJSON, &d); err != nil {
		panic(err)
	}
	return d.Packages
}()

var (
	reExtABI   = regexp.MustCompile(`\.(cpython-\d+[\w-]*|abi3)\.so$`)
	rePyVer    = regexp.MustCompile(`(?m)^\s*(?:__version__|VERSION|version)\s*[:=]\s*(?:str\s*=\s*)?['"](\d+\.\d+(?:\.\d+)?[\w.+-]*)['"]`)
	pyVerFiles = []string{"__init__.py", "__version__.py", "_version.py", "version.py", "__about__.py", "package_data.py"}
)

const pythonRemediation = "This package was installed without its dist-info metadata, so its version is unknown to the scanner. Install dependencies with pip's default layout and do not strip *.dist-info (for example, turn off 'slim' or 'strip' options)."

// pythonRoots returns the directories Python imports from: the function
// root, the two documented layer paths, and common vendoring directories.
func pythonRoots(idx *fileIndex) []string {
	roots := map[string]bool{"": true}
	for p := range idx.files {
		parts := strings.Split(p, "/")
		if parts[0] == "python" {
			roots["python"] = true
			if len(parts) > 4 && parts[1] == "lib" && strings.HasPrefix(parts[2], "python3") && parts[3] == "site-packages" {
				roots[strings.Join(parts[:4], "/")] = true
			}
		}
		for i, part := range parts[:len(parts)-1] {
			switch part {
			case "vendor", "vendored", "_vendor", "site-packages":
				roots[strings.Join(parts[:i+1], "/")] = true
			}
		}
	}
	out := make([]string, 0, len(roots))
	for r := range roots {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func detectPython(idx *fileIndex) ([]Finding, error) {
	var out []Finding
	seen := map[string]bool{}
	roots := pythonRoots(idx)
	// isRootDir reports whether dir is, or contains, another search root:
	// python/ seen from the function root is a layer path, not a package.
	isRootDir := func(dir string) bool {
		for _, r := range roots {
			if r == dir || strings.HasPrefix(r, dir+"/") {
				return true
			}
		}
		return false
	}
	for _, root := range roots {
		prefix := root
		if prefix != "" {
			prefix += "/"
		}
		// Top-level importables under this root: package directories with
		// Python files or extension modules, and single-file modules.
		pkgs := map[string][]string{}
		for p := range idx.files {
			rest, ok := strings.CutPrefix(p, prefix)
			if !ok {
				continue
			}
			top, sub, nested := strings.Cut(rest, "/")
			switch {
			case !nested && (strings.HasSuffix(top, ".py") || strings.HasSuffix(top, ".pyc")):
				pkgs[top] = append(pkgs[top], p) // single-file module, six.py
			case nested && !strings.Contains(top, ".") && top != "bin" && top != "node_modules" && top != "__pycache__":
				// Some published layers ship bytecode only (.pyc, no .py).
				if strings.HasSuffix(sub, ".py") || strings.HasSuffix(sub, ".pyc") || reExtABI.MatchString(sub) {
					pkgs[top] = append(pkgs[top], p)
				}
			}
		}
		for top, members := range pkgs {
			key := prefix + top
			if seen[key] || isRootDir(key) || anyOwned(idx, members) {
				continue
			}
			f, ok, err := classifyPython(idx, prefix, top, members)
			if err != nil {
				return nil, err
			}
			if ok {
				seen[key] = true
				out = append(out, f)
			}
		}
	}
	return out, nil
}

func anyOwned(idx *fileIndex, members []string) bool {
	for _, m := range members {
		if idx.owned[m] {
			return true
		}
	}
	return false
}

// classifyPython decides whether an unowned importable is third-party code
// installed without metadata. Spike A found structural signals separate
// most third-party packages from first-party code; small pure-Python
// packages need the name list.
func classifyPython(idx *fileIndex, prefix, top string, members []string) (Finding, bool, error) {
	module := strings.TrimSuffix(strings.TrimSuffix(top, ".pyc"), ".py")
	isFile := module != top
	f := Finding{Kind: StrippedPython, Path: prefix + top, Remediation: pythonRemediation}
	if !isFile {
		f.Path += "/"
	}
	dist, known := pypiNames[module]
	if known {
		f.Signals = append(f.Signals, "known-pypi-import-name")
	}
	if !isFile {
		dir := prefix + top
		for _, m := range members {
			if reExtABI.MatchString(m) {
				f.Signals = appendUnique(f.Signals, "extension-module")
			}
		}
		for p := range idx.files {
			if !strings.HasPrefix(p, dir+"/") {
				continue
			}
			switch {
			case path.Base(p) == "py.typed":
				f.Signals = appendUnique(f.Signals, "py.typed")
			case strings.HasSuffix(p, ".pyi"), path.Base(p) == "cacert.pem":
				f.Signals = appendUnique(f.Signals, "package-data")
			}
		}
		if len(members) >= 15 {
			f.Signals = appendUnique(f.Signals, "large-package")
		}
	}
	if len(f.Signals) == 0 {
		return f, false, nil
	}
	sort.Strings(f.Signals)
	f.Confidence = High

	version := ""
	candidates := []string{prefix + top}
	if !isFile {
		candidates = candidates[:0]
		for _, vf := range pyVerFiles {
			candidates = append(candidates, prefix+top+"/"+vf)
		}
	}
	for _, c := range candidates {
		if _, ok := idx.files[c]; !ok {
			continue
		}
		body, err := idx.read(c, 1<<20)
		if err != nil {
			return f, false, err
		}
		if m := rePyVer.FindSubmatch(body); m != nil {
			version = string(m[1])
			break
		}
	}
	name, method := module, "import-name"
	if known {
		name, method = dist, "import-name-list"
	}
	if version != "" {
		method += "+version-file"
	}
	f.Recovered = []Recovered{{Name: name, Version: version, Ecosystem: "pypi", Method: method}}
	return f, true, nil
}
