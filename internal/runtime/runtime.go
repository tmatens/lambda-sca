// Package runtime holds the Lambda runtime model: which runtime identifiers
// exist, where each runtime family looks for packages in the function and
// its layers, and which of those places wins. The model is data
// (model.json), and every rule in it names its source. Where the sources are
// silent, the model says so instead of guessing: Order returns Ambiguous.
package runtime

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/tmatens/lambda-sca/internal/errs"
)

//go:embed model.json
var modelJSON []byte

// Family is a runtime language family.
type Family string

// Families. Only Python, Node.js and Java are modelled in MVP1.
const (
	Python   Family = "python"
	NodeJS   Family = "nodejs"
	Java     Family = "java"
	Ruby     Family = "ruby"
	DotNet   Family = "dotnet"
	Provided Family = "provided"
	Go       Family = "go"
)

// Confidence says how a rule is known.
type Confidence string

// Confidence levels. Only documented and observed rules decide an order.
const (
	Documented Confidence = "documented" // stated in AWS documentation
	Observed   Confidence = "observed"   // measured by the precedence experiment
)

// Origin is where a search root lives.
type Origin string

// Origins.
const (
	FunctionOrigin Origin = "function"
	LayerOrigin    Origin = "layer"
)

// Citation is a source for a rule.
type Citation struct {
	ID       string `json:"-"`
	URL      string `json:"url"`
	Copied   string `json:"copied"` // date the page copy was taken; empty if unknown
	Says     string `json:"says"`
	Verbatim bool   `json:"verbatim"` // Says is a quote rather than a summary
	Source   string `json:"source"`   // where in this repository the evidence is kept
}

// Runtime is one Lambda runtime identifier.
type Runtime struct {
	ID            string `json:"id"`
	Family        Family `json:"family"`
	Version       string `json:"version"`
	OS            string `json:"os"`
	Deprecation   string `json:"deprecation"`
	Status        string `json:"status"` // "supported" or "deprecated"
	ContainerOnly bool   `json:"containerOnly,omitempty"`
	Cite          string `json:"cite"`
}

// Deprecated reports whether AWS lists the runtime as deprecated.
func (r Runtime) Deprecated() bool { return r.Status == "deprecated" }

// Modelled reports whether the runtime's search roots and rules are modelled.
func (r Runtime) Modelled() bool {
	_, ok := model.Families[r.Family]
	return ok
}

// Root is a directory the runtime searches for packages.
type Root struct {
	ID     string `json:"id"`
	Origin Origin `json:"origin"`
	// Path is relative to the origin's root (/var/task for the function,
	// /opt for a layer). "{version}" is replaced by the runtime version.
	Path       string     `json:"path"`
	Kind       string     `json:"kind"`
	Confidence Confidence `json:"confidence"`
	Cite       string     `json:"cite"`
	Note       string     `json:"note,omitempty"`
}

// Rule says that packages under root First are found before those under
// root Then.
type Rule struct {
	First      string     `json:"first"`
	Then       string     `json:"then"`
	Confidence Confidence `json:"confidence"`
	Cite       string     `json:"cite"`
}

// WithinRoot says how entries inside one root are ordered, for example jars
// in a lib directory.
type WithinRoot struct {
	Root       string     `json:"root"`
	Order      string     `json:"order"` // "unicode": sorted by code point
	Confidence Confidence `json:"confidence"`
	Cite       string     `json:"cite"`
}

type familyModel struct {
	Roots             []Root       `json:"roots"`
	Rules             []Rule       `json:"rules"`
	OrderedWithinRoot []WithinRoot `json:"orderedWithinRoot,omitempty"`
}

type modelFile struct {
	Citations map[string]*Citation    `json:"citations"`
	Families  map[Family]*familyModel `json:"families"`
	Runtimes  []Runtime               `json:"runtimes"`
	byID      map[string]Runtime      `json:"-"`
}

var model = mustLoad(modelJSON)

func mustLoad(data []byte) *modelFile {
	m, err := load(data)
	if err != nil {
		panic(err)
	}
	return m
}

func load(data []byte) (*modelFile, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m modelFile
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("runtime model: %w", err)
	}
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("runtime model: %w", err)
	}
	return &m, nil
}

// validate checks that every rule cites a known source, every reference
// names a known root, and identifiers are unique.
func (m *modelFile) validate() error {
	for id, c := range m.Citations {
		c.ID = id
		if c.URL == "" || c.Says == "" || c.Source == "" {
			return fmt.Errorf("citation %q is incomplete", id)
		}
	}
	cite := func(what, id string) error {
		if _, ok := m.Citations[id]; !ok {
			return fmt.Errorf("%s cites unknown source %q", what, id)
		}
		return nil
	}
	known := func(c Confidence) bool { return c == Documented || c == Observed }
	for fam, f := range m.Families {
		roots := map[string]bool{}
		for _, r := range f.Roots {
			if roots[r.ID] {
				return fmt.Errorf("%s: duplicate root %q", fam, r.ID)
			}
			roots[r.ID] = true
			if r.Origin != FunctionOrigin && r.Origin != LayerOrigin {
				return fmt.Errorf("%s root %q: bad origin %q", fam, r.ID, r.Origin)
			}
			if !known(r.Confidence) {
				return fmt.Errorf("%s root %q: bad confidence %q", fam, r.ID, r.Confidence)
			}
			if err := cite(fmt.Sprintf("%s root %q", fam, r.ID), r.Cite); err != nil {
				return err
			}
		}
		for _, r := range f.Rules {
			if !roots[r.First] || !roots[r.Then] || r.First == r.Then {
				return fmt.Errorf("%s rule %s before %s: unknown or identical roots", fam, r.First, r.Then)
			}
			if !known(r.Confidence) {
				return fmt.Errorf("%s rule %s before %s: bad confidence %q", fam, r.First, r.Then, r.Confidence)
			}
			if err := cite(fmt.Sprintf("%s rule %s before %s", fam, r.First, r.Then), r.Cite); err != nil {
				return err
			}
		}
		for _, w := range f.OrderedWithinRoot {
			if !roots[w.Root] || w.Order != "unicode" || !known(w.Confidence) {
				return fmt.Errorf("%s ordering within %q is invalid", fam, w.Root)
			}
			if err := cite(fmt.Sprintf("%s ordering within %q", fam, w.Root), w.Cite); err != nil {
				return err
			}
		}
	}
	m.byID = map[string]Runtime{}
	for _, r := range m.Runtimes {
		if _, dup := m.byID[r.ID]; dup {
			return fmt.Errorf("duplicate runtime %q", r.ID)
		}
		if r.Status != "supported" && r.Status != "deprecated" {
			return fmt.Errorf("runtime %q: bad status %q", r.ID, r.Status)
		}
		if err := cite("runtime "+r.ID, r.Cite); err != nil {
			return err
		}
		m.byID[r.ID] = r
	}
	return nil
}

// Lookup returns the runtime with identifier id. Deprecated runtimes are
// returned too, since functions on them keep running; callers flag them.
func Lookup(id string) (Runtime, error) {
	r, ok := model.byID[id]
	if !ok {
		return Runtime{}, fmt.Errorf("%w: unknown runtime %q; see 'lambda-sca runtimes' for the list", errs.ErrInput, id)
	}
	return r, nil
}

// All returns every known runtime, supported first, then by identifier.
func All() []Runtime {
	out := append([]Runtime(nil), model.Runtimes...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Deprecated() != out[j].Deprecated() {
			return !out[i].Deprecated()
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// CitationFor returns a citation by id.
func CitationFor(id string) (Citation, bool) {
	c, ok := model.Citations[id]
	if !ok {
		return Citation{}, false
	}
	return *c, true
}

// Roots returns the runtime's search roots with "{version}" filled in, in
// model order. It returns nil for a runtime that is not modelled.
func (r Runtime) Roots() []Root {
	f, ok := model.Families[r.Family]
	if !ok {
		return nil
	}
	out := make([]Root, len(f.Roots))
	for i, root := range f.Roots {
		root.Path = strings.ReplaceAll(root.Path, "{version}", r.Version)
		out[i] = root
	}
	return out
}

// Location is a search root in a particular origin. Layer is the layer's
// position in attach order, starting at 0; it is ignored for the function.
type Location struct {
	Root  string
	Layer int
}

// Verdict is the outcome of comparing two locations.
type Verdict int

// Verdicts.
const (
	// Ambiguous means the sources do not settle the order.
	Ambiguous Verdict = iota
	// AFirst means a is found before b.
	AFirst
	// BFirst means b is found before a.
	BFirst
)

func (v Verdict) String() string {
	switch v {
	case AFirst:
		return "a-first"
	case BFirst:
		return "b-first"
	}
	return "ambiguous"
}

// Order is a verdict with its justification.
type Order struct {
	Verdict Verdict
	// Cite names the source when the verdict is not Ambiguous.
	Cite string
	// Reason explains an Ambiguous verdict.
	Reason string
}

// Order compares two locations of the same runtime. It never guesses: if no
// documented or observed rule decides, the verdict is Ambiguous with the
// reason.
func (r Runtime) Order(a, b Location) Order {
	f, ok := model.Families[r.Family]
	if !ok {
		return Order{Reason: fmt.Sprintf("runtime family %q is not modelled", r.Family)}
	}
	roots := map[string]Root{}
	for _, root := range f.Roots {
		roots[root.ID] = root
	}
	ra, okA := roots[a.Root]
	rb, okB := roots[b.Root]
	if !okA || !okB {
		return Order{Reason: "unknown search root"}
	}
	if ra.Origin == LayerOrigin && rb.Origin == LayerOrigin {
		if a.Layer != b.Layer && a.Root == b.Root {
			// Both layers write into the same /opt directory. AWS states the
			// merge order but not which layer's file survives a collision.
			return Order{Reason: "the documentation gives the layer merge order but not which layer wins a collision (adding-layers)"}
		}
	}
	for _, rule := range f.Rules {
		switch {
		case rule.First == a.Root && rule.Then == b.Root:
			return Order{Verdict: AFirst, Cite: rule.Cite}
		case rule.First == b.Root && rule.Then == a.Root:
			return Order{Verdict: BFirst, Cite: rule.Cite}
		}
	}
	if a == b {
		return Order{Reason: "same location"}
	}
	return Order{Reason: fmt.Sprintf("no documented order between %s and %s for %s", a.Root, b.Root, r.Family)}
}

// OrderedWithin reports whether entries inside the root are loaded in a
// documented order, and the citation for it.
func (r Runtime) OrderedWithin(root string) (WithinRoot, bool) {
	f, ok := model.Families[r.Family]
	if !ok {
		return WithinRoot{}, false
	}
	for _, w := range f.OrderedWithinRoot {
		if w.Root == root {
			return w, true
		}
	}
	return WithinRoot{}, false
}
