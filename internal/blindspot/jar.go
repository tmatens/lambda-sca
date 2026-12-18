package blindspot

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// Package segments shading tools and conventions use for relocated code.
// "thirdparty" is not one: Guava ships its own com.google.thirdparty.
var reRelocated = regexp.MustCompile(`/(shaded|repackaged|relocated)/`)

const shadedRemediation = "Classes were merged into this jar without the Maven descriptors that identify them, so their versions are unknown. Keep META-INF/maven/** when shading (maven-shade keeps it by default), or ship dependencies as separate jars in lib/."

func detectJars(idx *fileIndex) ([]Finding, error) {
	var out []Finding
	for p, n := range idx.nested {
		if n.Format != "zip" || n.Problem != "" || path.Ext(strings.ToLower(p)) != ".jar" && path.Ext(strings.ToLower(p)) != ".war" && path.Ext(strings.ToLower(p)) != ".ear" {
			continue
		}
		if f, ok := analyseJar(p, n.Names, false); ok {
			out = append(out, f)
		}
	}
	// A function deployed as one jar is extracted: its classes and
	// descriptors are loose files at the root.
	var loose []string
	for p := range idx.files {
		if strings.HasSuffix(p, ".class") || strings.HasPrefix(p, "META-INF/maven/") {
			if !strings.HasPrefix(p, "lib/") && !strings.HasPrefix(p, "java/") {
				loose = append(loose, p)
			}
		}
	}
	if len(loose) > 0 {
		if f, ok := analyseJar("", loose, true); ok {
			f.Path = "./"
			f.SubKind = "function-jar"
			out = append(out, f)
		}
	}
	return out, nil
}

// analyseJar flags a jar whose classes span several top-level package roots
// with fewer Maven descriptors than roots, or that contains relocated
// packages. A library jar has one or two roots (spike A), and the cataloger
// identifies a library jar by its manifest and file name anyway.
//
// loose is set for a function deployed as one jar, whose classes Lambda
// extracts into /var/task. Nothing identifies loose classes, so two roots
// with no descriptor at all are enough: one may be the function's own code,
// the other was merged in without anything naming its version.
func analyseJar(p string, names []string, loose bool) (Finding, bool) {
	f := Finding{Kind: ShadedJar, Path: p, Remediation: shadedRemediation}
	descriptors := 0
	roots := map[string]bool{}
	for _, e := range names {
		if strings.HasPrefix(e, "META-INF/maven/") && strings.HasSuffix(e, "/pom.properties") {
			descriptors++
			continue
		}
		if !strings.HasSuffix(e, ".class") || strings.HasPrefix(e, "META-INF/") || path.Base(e) == "module-info.class" {
			continue
		}
		if reRelocated.MatchString("/" + e) {
			f.Signals = appendUnique(f.Signals, "relocated-packages")
		}
		parts := strings.Split(e, "/")
		if len(parts) >= 3 {
			roots[parts[0]+"."+parts[1]] = true
		}
	}
	if len(roots) >= 3 && descriptors < len(roots) || loose && len(roots) >= 2 && descriptors == 0 {
		f.Signals = appendUnique(f.Signals, "merged-without-descriptors")
	}
	if len(f.Signals) == 0 {
		return f, false
	}
	f.Confidence = High
	var rs []string
	for r := range roots {
		rs = append(rs, r)
	}
	sort.Strings(rs)
	for _, r := range rs {
		f.Recovered = append(f.Recovered, Recovered{Name: r, Ecosystem: "java-package-prefix", Method: "package-prefix"})
	}
	return f, true
}
