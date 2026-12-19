package resolve

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tmatens/lambda-sca/internal/catalog"
	"github.com/tmatens/lambda-sca/internal/runtime"
	"github.com/tmatens/lambda-sca/internal/scan"
)

type pkg struct {
	origin  int // 0 = function, n = layer n-1
	typ     string
	name    string
	version string
	loc     string
}

func inventory(pkgs ...pkg) *scan.Inventory {
	inv := &scan.Inventory{}
	byOrigin := map[int]*scan.OriginContent{}
	maxOrigin := 0
	for _, p := range pkgs {
		maxOrigin = max(maxOrigin, p.origin)
	}
	for i := 0; i <= maxOrigin; i++ {
		o := scan.Origin{Kind: scan.FunctionOrigin, Name: "fn.zip"}
		if i > 0 {
			o = scan.Origin{Kind: scan.LayerOrigin, Layer: i - 1, Name: fmt.Sprintf("layer%d", i)}
		}
		inv.Origins = append(inv.Origins, scan.OriginContent{Origin: o})
	}
	for i := range inv.Origins {
		byOrigin[i] = &inv.Origins[i]
	}
	for _, p := range pkgs {
		oc := byOrigin[p.origin]
		oc.Packages = append(oc.Packages, catalog.Package{Name: p.name, Version: p.version, Type: p.typ, Locations: []string{p.loc}})
	}
	return inv
}

func lookup(t *testing.T, id string) runtime.Runtime {
	t.Helper()
	r, err := runtime.Lookup(id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// summary renders each resolution as "origin:name@version=status[>winner]".
func summary(res []Resolution) string {
	var parts []string
	for _, r := range res {
		s := fmt.Sprintf("%s%d:%s@%s=%s", r.Copy.Origin.Kind[:1], r.Copy.Origin.Layer, r.Copy.Package.Name, r.Copy.Package.Version, r.Status)
		if r.By != nil {
			s += ">" + r.By.Package.Version
		}
		if r.MergeCollision {
			s += "!collision"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

func TestResolve(t *testing.T) {
	tests := []struct {
		name    string
		runtime string
		pkgs    []pkg
		want    string
	}{
		{
			name:    "python function beats layer",
			runtime: "python3.12",
			pkgs: []pkg{
				{0, "python", "requests", "2.32.0", "requests-2.32.0.dist-info/METADATA"},
				{1, "python", "requests", "2.31.0", "python/requests-2.31.0.dist-info/METADATA"},
			},
			want: "f0:requests@2.32.0=loaded l0:requests@2.31.0=shadowed>2.32.0",
		},
		{
			name:    "python name normalisation",
			runtime: "python3.12",
			pkgs: []pkg{
				{0, "python", "Typing_Extensions", "4.9.0", "typing_extensions-4.9.0.dist-info/METADATA"},
				{1, "python", "typing-extensions", "4.8.0", "python/lib/python3.12/site-packages/typing_extensions-4.8.0.dist-info/METADATA"},
			},
			want: "f0:Typing_Extensions@4.9.0=loaded l0:typing-extensions@4.8.0=shadowed>4.9.0",
		},
		{
			name:    "python two layers, same directory: merge collision",
			runtime: "python3.12",
			pkgs: []pkg{
				{1, "python", "urllib3", "1.26.18", "python/urllib3-1.26.18.dist-info/METADATA"},
				{2, "python", "urllib3", "2.0.7", "python/urllib3-2.0.7.dist-info/METADATA"},
			},
			want: "l0:urllib3@1.26.18=ambiguous!collision l1:urllib3@2.0.7=ambiguous!collision",
		},
		{
			name:    "extension binaries are loaded, each in its own process",
			runtime: "python3.12",
			pkgs: []pkg{
				{0, "go-module", "golang.org/x/net", "0.20.0", "bin/tool"},
				{1, "go-module", "golang.org/x/net", "0.30.0", "extensions/collector"},
				{2, "go-module", "golang.org/x/net", "0.25.0", "extensions/agent"},
				{2, "go-module", "golang.org/x/text", "0.14.0", "otel/bin/helper"},
			},
			want: "f0:golang.org/x/net@0.20.0=loaded l0:golang.org/x/net@0.30.0=loaded l1:golang.org/x/net@0.25.0=loaded l1:golang.org/x/text@0.14.0=ambiguous",
		},
		{
			name:    "a node package beside an extension is not under it",
			runtime: "nodejs20.x",
			pkgs: []pkg{
				{1, "npm", "left-pad", "1.3.0", "extensions/node_modules/left-pad/package.json"},
			},
			want: "l0:left-pad@1.3.0=ambiguous",
		},
		{
			name:    "node layer copy with a sibling that may require it is not shadowed",
			runtime: "nodejs22.x",
			pkgs: []pkg{
				{0, "npm", "minimist", "1.2.8", "node_modules/minimist/package.json"},
				{1, "npm", "minimist", "1.2.0", "nodejs/node_modules/minimist/package.json"},
				{1, "npm", "somepkg", "1.0.0", "nodejs/node_modules/somepkg/package.json"},
			},
			want: "f0:minimist@1.2.8=loaded l0:minimist@1.2.0=ambiguous l0:somepkg@1.0.0=loaded",
		},
		{
			name:    "node: a package in another layer directory can reach it too",
			runtime: "nodejs22.x",
			pkgs: []pkg{
				{0, "npm", "minimist", "1.2.8", "node_modules/minimist/package.json"},
				{1, "npm", "minimist", "1.2.0", "nodejs/node_modules/minimist/package.json"},
				{2, "npm", "other", "1.0.0", "nodejs/node22/node_modules/other/package.json"},
			},
			want: "f0:minimist@1.2.8=loaded l0:minimist@1.2.0=ambiguous l1:other@1.0.0=loaded",
		},
		{
			name:    "node layer copy that is the layers' only package is shadowed",
			runtime: "nodejs22.x",
			pkgs: []pkg{
				{0, "npm", "minimist", "1.2.8", "node_modules/minimist/package.json"},
				{0, "npm", "other", "1.0.0", "node_modules/other/package.json"},
				{1, "npm", "minimist", "1.2.0", "nodejs/node_modules/minimist/package.json"},
			},
			want: "f0:minimist@1.2.8=loaded f0:other@1.0.0=loaded l0:minimist@1.2.0=shadowed>1.2.8",
		},
		{
			name:    "python merge collision marks only the colliding layer copies",
			runtime: "python3.12",
			pkgs: []pkg{
				{0, "python", "requests", "2.19.0", "requests-2.19.0.dist-info/METADATA"},
				{1, "python", "requests", "2.31.0", "python/requests-2.31.0.dist-info/METADATA"},
				{2, "python", "requests", "2.25.0", "python/lib/python3.12/site-packages/requests-2.25.0.dist-info/METADATA"},
				{3, "python", "requests", "2.28.0", "python/requests-2.28.0.dist-info/METADATA"},
			},
			want: "f0:requests@2.19.0=loaded l0:requests@2.31.0=shadowed>2.19.0!collision l1:requests@2.25.0=shadowed>2.19.0 l2:requests@2.28.0=shadowed>2.19.0!collision",
		},
		{
			name:    "a package tarball under node_modules does not compete with the installed copy",
			runtime: "nodejs22.x",
			pkgs: []pkg{
				{0, "npm", "minimist", "1.2.8", "node_modules/minimist/package.json"},
				{0, "npm", "minimist", "1.2.0", "node_modules/.cache/minimist-1.2.0.tgz"},
			},
			want: "f0:minimist@1.2.8=loaded f0:minimist@1.2.0=ambiguous",
		},
		{
			name:    "a package tarball alone is ambiguous, not loaded",
			runtime: "nodejs22.x",
			pkgs: []pkg{
				{0, "npm", "minimist", "1.2.0", "node_modules/.cache/minimist-1.2.0.tgz"},
			},
			want: "f0:minimist@1.2.0=ambiguous",
		},
		{
			name:    "python layer directories are not ordered",
			runtime: "python3.12",
			pkgs: []pkg{
				{1, "python", "idna", "3.6", "python/idna-3.6.dist-info/METADATA"},
				{1, "python", "idna", "3.4", "python/lib/python3.12/site-packages/idna-3.4.dist-info/METADATA"},
			},
			want: "l0:idna@3.6=ambiguous l0:idna@3.4=ambiguous",
		},
		{
			name:    "python site-packages for another version is off the path",
			runtime: "python3.12",
			pkgs: []pkg{
				{1, "python", "six", "1.16.0", "python/lib/python3.9/site-packages/six-1.16.0.dist-info/METADATA"},
			},
			want: "l0:six@1.16.0=ambiguous",
		},
		{
			name:    "node function beats both layer directories",
			runtime: "nodejs22.x",
			pkgs: []pkg{
				{0, "npm", "axios", "1.7.0", "node_modules/axios/package.json"},
				{1, "npm", "axios", "1.6.0", "nodejs/node_modules/axios/package.json"},
				{2, "npm", "axios", "1.5.0", "nodejs/node22/node_modules/axios/package.json"},
			},
			want: "f0:axios@1.7.0=loaded l0:axios@1.6.0=shadowed>1.7.0 l1:axios@1.5.0=shadowed>1.7.0",
		},
		{
			name:    "node nested copy follows its parent",
			runtime: "nodejs22.x",
			pkgs: []pkg{
				{0, "npm", "jsonwebtoken", "9.0.0", "node_modules/jsonwebtoken/package.json"},
				{0, "npm", "semver", "7.5.4", "node_modules/semver/package.json"},
				{0, "npm", "semver", "5.7.2", "node_modules/jsonwebtoken/node_modules/semver/package.json"},
				{1, "npm", "jsonwebtoken", "8.5.1", "nodejs/node_modules/jsonwebtoken/package.json"},
				{1, "npm", "semver", "5.7.1", "nodejs/node_modules/jsonwebtoken/node_modules/semver/package.json"},
			},
			want: "f0:jsonwebtoken@9.0.0=loaded f0:semver@7.5.4=loaded f0:semver@5.7.2=loaded l0:jsonwebtoken@8.5.1=shadowed>9.0.0 l0:semver@5.7.1=shadowed>9.0.0",
		},
		{
			name:    "node scoped package",
			runtime: "nodejs22.x",
			pkgs: []pkg{
				{0, "npm", "@aws-sdk/client-s3", "3.600.0", "node_modules/@aws-sdk/client-s3/package.json"},
				{1, "npm", "@aws-sdk/client-s3", "3.500.0", "nodejs/node_modules/@aws-sdk/client-s3/package.json"},
			},
			want: "f0:@aws-sdk/client-s3@3.600.0=loaded l0:@aws-sdk/client-s3@3.500.0=shadowed>3.600.0",
		},
		{
			name:    "a vendored copy off the path is not shadowed by an installed one",
			runtime: "python3.12",
			pkgs: []pkg{
				{1, "python", "packaging", "26.3", "python/setuptools/_vendor/packaging-26.3.dist-info/METADATA"},
				{1, "python", "packaging", "26.4", "python/packaging-26.4.dist-info/METADATA"},
			},
			want: "l0:packaging@26.3=ambiguous l0:packaging@26.4=loaded",
		},
		{
			name:    "off-path copies do not stop an on-path order deciding",
			runtime: "nodejs22.x",
			pkgs: []pkg{
				{0, "npm", "axios", "1.7.0", "node_modules/axios/package.json"},
				{1, "npm", "axios", "1.6.0", "nodejs/node_modules/axios/package.json"},
				{1, "npm", "axios", "1.5.0", "nodejs/node18/node_modules/axios/package.json"},
			},
			want: "f0:axios@1.7.0=loaded l0:axios@1.6.0=shadowed>1.7.0 l0:axios@1.5.0=ambiguous",
		},
		{
			name:    "node versioned directory for another runtime is off the path",
			runtime: "nodejs22.x",
			pkgs: []pkg{
				{1, "npm", "lodash", "4.17.20", "nodejs/node18/node_modules/lodash/package.json"},
			},
			want: "l0:lodash@4.17.20=ambiguous",
		},
		{
			name:    "java jars in the function lib: Unicode order",
			runtime: "java21",
			pkgs: []pkg{
				{0, "java-archive", "guava", "32.0.0", "lib/guava-32.0.0.jar"},
				{0, "java-archive", "guava", "31.1", "lib/guava-31.1.jar"},
			},
			want: "f0:guava@32.0.0=shadowed>31.1 f0:guava@31.1=loaded",
		},
		{
			name:    "java function against layer is not documented",
			runtime: "java21",
			pkgs: []pkg{
				{0, "java-archive", "guava", "32.0.0", "lib/guava-32.0.0.jar"},
				{1, "java-archive", "guava", "31.1", "java/lib/guava-31.1.jar"},
			},
			want: "f0:guava@32.0.0=ambiguous l0:guava@31.1=ambiguous",
		},
		{
			name:    "single copy is loaded",
			runtime: "java21",
			pkgs: []pkg{
				{1, "java-archive", "commons-text", "1.9", "java/lib/commons-text-1.9.jar"},
			},
			want: "l0:commons-text@1.9=loaded",
		},
		{
			name:    "unmodelled runtime",
			runtime: "dotnet10",
			pkgs: []pkg{
				{0, "dotnet", "Newtonsoft.Json", "13.0.1", "app.deps.json"},
			},
			want: "f0:Newtonsoft.Json@13.0.1=not-modelled",
		},
		{
			name:    "ruby single gems are loaded from function and layer",
			runtime: "ruby3.4",
			pkgs: []pkg{
				{0, "gem", "rack", "3.0.0", "vendor/bundle/ruby/3.4.0/specifications/rack-3.0.0.gemspec"},
				{1, "gem", "json", "2.7.0", "ruby/gems/3.4.0/specifications/json-2.7.0.gemspec"},
				{1, "gem", "csv", "3.3.0", "ruby/gems/3.4.0/specifications/default/csv-3.3.0.gemspec"},
			},
			want: "f0:rack@3.0.0=loaded l0:json@2.7.0=loaded l0:csv@3.3.0=loaded",
		},
		{
			name:    "ruby copies in function and layer are ambiguous",
			runtime: "ruby3.4",
			pkgs: []pkg{
				{0, "gem", "rack", "3.0.0", "vendor/bundle/ruby/3.4.0/specifications/rack-3.0.0.gemspec"},
				{1, "gem", "rack", "3.1.0", "ruby/gems/3.4.0/specifications/rack-3.1.0.gemspec"},
			},
			want: "f0:rack@3.0.0=ambiguous l0:rack@3.1.0=ambiguous",
		},
		{
			name:    "ruby gems for another Ruby version are off the search path",
			runtime: "ruby3.3",
			pkgs: []pkg{
				{1, "gem", "rack", "3.1.0", "ruby/gems/3.3.0/specifications/rack-3.1.0.gemspec"},
				{1, "gem", "rack", "3.1.0", "ruby/gems/3.4.0/specifications/rack-3.1.0.gemspec"},
				{0, "gem", "json", "2.7.0", "vendor/bundle/ruby/3.4.0/specifications/json-2.7.0.gemspec"},
			},
			want: "f0:json@2.7.0=ambiguous l0:rack@3.1.0=loaded l0:rack@3.1.0=ambiguous",
		},
		{
			name:    "one layer's platform builds of a gem are not a merge collision",
			runtime: "ruby3.3",
			pkgs: []pkg{
				{1, "gem", "google-protobuf", "4.36.2", "ruby/gems/3.3.0/specifications/google-protobuf-4.36.2-x86_64-linux-gnu.gemspec"},
				{1, "gem", "google-protobuf", "4.36.2", "ruby/gems/3.3.0/specifications/google-protobuf-4.36.2-aarch64-linux-gnu.gemspec"},
			},
			want: "l0:google-protobuf@4.36.2=ambiguous l0:google-protobuf@4.36.2=ambiguous",
		},
		{
			name:    "ruby gem source trees and lockfiles are not placed",
			runtime: "ruby3.3",
			pkgs: []pkg{
				{0, "gem", "mygem", "0.1.0", "vendor/bundle/ruby/3.3.0/bundler/gems/mygem-abc123/mygem.gemspec"},
				{0, "gem", "rack", "3.1.0", "Gemfile.lock"},
			},
			want: "f0:mygem@0.1.0=ambiguous f0:rack@3.1.0=ambiguous",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := summary(Resolve(lookup(t, tt.runtime), inventory(tt.pkgs...)))
			if got != tt.want {
				t.Errorf("\ngot  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestResolveExplains(t *testing.T) {
	res := Resolve(lookup(t, "python3.12"), inventory(
		pkg{0, "python", "requests", "2.32.0", "requests-2.32.0.dist-info/METADATA"},
		pkg{1, "python", "requests", "2.31.0", "python/requests-2.31.0.dist-info/METADATA"},
		pkg{2, "python", "certifi", "1", "python/certifi-1.dist-info/METADATA"},
		pkg{3, "python", "certifi", "2", "python/certifi-2.dist-info/METADATA"},
	))
	for _, r := range res {
		switch r.Status {
		case Loaded, Shadowed:
			if r.Copy.Package.Name == "requests" && r.Cite != "python-package" {
				t.Errorf("%s: cite = %q", r.Copy.Package.Name, r.Cite)
			}
		case Ambiguous:
			if r.Reason == "" || len(r.Candidates) != 1 {
				t.Errorf("ambiguous without reason or candidates: %+v", r)
			}
		}
	}
}

// TestResolveRubyReason checks that two gem copies say why order does not
// decide: RubyGems picks by version.
func TestResolveRubyReason(t *testing.T) {
	res := Resolve(lookup(t, "ruby3.3"), inventory(
		pkg{0, "gem", "rack", "3.0.0", "vendor/bundle/ruby/3.3.0/specifications/rack-3.0.0.gemspec"},
		pkg{1, "gem", "rack", "3.1.0", "ruby/gems/3.3.0/specifications/rack-3.1.0.gemspec"},
	))
	for _, r := range res {
		if r.Status != Ambiguous || !strings.Contains(r.Reason, "by version and platform") || len(r.Candidates) != 1 {
			t.Errorf("%s in %s: %s, %q, %d candidates", r.Copy.Package.Name, r.Copy.Origin.Kind, r.Status, r.Reason, len(r.Candidates))
		}
	}
}
