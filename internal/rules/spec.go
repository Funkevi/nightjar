// Package rules loads YAML detection rules and evaluates them against events.
//
// Two kinds of rule:
//
//   - single-event rules: one `when` condition;
//   - sequence rules: ordered steps, each with a condition and a relation to
//     the process that matched the previous step (same_process, lineage,
//     related, container, any), all inside a time window. A sequence raises
//     one alert carrying the whole chain.
//
// Conditions are expr-lang expressions over Env. `$name` expands a list (to an
// array literal) or a macro (to a parenthesised expression).
package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/parser"
	"github.com/expr-lang/expr/vm"
	"gopkg.in/yaml.v3"

	"github.com/Funkevi/nightjar/internal/event"
)

type File struct {
	Lists  map[string][]any  `yaml:"lists"`
	Macros map[string]string `yaml:"macros"`
	Watch  []WatchSpec       `yaml:"watch"`
	Rules  []RuleSpec        `yaml:"rules"`
}

// WatchSpec feeds the kernel-side filter: `on` is any of read, write, unix.
type WatchSpec struct {
	Path   string   `yaml:"path"`
	Suffix string   `yaml:"suffix"`
	On     []string `yaml:"on"`
}

type RuleSpec struct {
	ID          string   `yaml:"id"`
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Severity    string   `yaml:"severity"`
	Mitre       []string `yaml:"mitre"`
	When        string   `yaml:"when"`
	Output      string   `yaml:"output"`
	Sequence    *SeqSpec `yaml:"sequence"`
	Dedupe      string   `yaml:"dedupe"`
	Enabled     *bool    `yaml:"enabled"`
}

type SeqSpec struct {
	Within string     `yaml:"within"`
	Steps  []StepSpec `yaml:"steps"`
}

type StepSpec struct {
	ID       string `yaml:"id"`
	When     string `yaml:"when"`
	Relation string `yaml:"relation"`
}

var severities = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Load reads a rules file, or every *.yaml / *.yml in a directory (sorted).
func Load(path string) (*File, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	files := []string{path}
	if st.IsDir() {
		files = nil
		for _, pat := range []string{"*.yaml", "*.yml"} {
			m, _ := filepath.Glob(filepath.Join(path, pat))
			files = append(files, m...)
		}
		sort.Strings(files)
	}
	out := &File{Lists: map[string][]any{}, Macros: map[string]string{}}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var part File
		if err := yaml.Unmarshal(b, &part); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for k, v := range part.Lists {
			out.Lists[k] = v
		}
		for k, v := range part.Macros {
			out.Macros[k] = v
		}
		out.Watch = append(out.Watch, part.Watch...)
		out.Rules = append(out.Rules, part.Rules...)
	}
	return out, nil
}

var reRef = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)`)

// Expand substitutes $list and $macro references.
func (f *File) Expand(src string) (string, error) {
	var err error
	for depth := 0; depth < 12 && strings.Contains(src, "$"); depth++ {
		src = reRef.ReplaceAllStringFunc(src, func(m string) string {
			name := m[1:]
			if l, ok := f.Lists[name]; ok {
				q := make([]string, len(l))
				for i, v := range l {
					if s, ok := v.(string); ok {
						q[i] = strconv.Quote(s)
					} else {
						q[i] = fmt.Sprint(v) // numbers stay numbers
					}
				}
				return "[" + strings.Join(q, ", ") + "]"
			}
			if mac, ok := f.Macros[name]; ok {
				return "(" + mac + ")"
			}
			err = fmt.Errorf("unknown list or macro $%s", name)
			return m
		})
		if err != nil {
			return "", err
		}
	}
	return src, nil
}

// ---- compiled forms ----

type cond struct {
	src          string
	prog         *vm.Program
	types        map[event.Type]bool // nil: any type
	needSiblings bool
}

func (c *cond) appliesTo(t event.Type) bool { return c.types == nil || c.types[t] }

type relation int

const (
	relLineage relation = iota // same process or a descendant of the previous step's process
	relSameProcess
	relRelated // lineage either way, or siblings
	relContainer
	relAny
)

var relations = map[string]relation{
	"": relLineage, "lineage": relLineage, "same_process": relSameProcess,
	"related": relRelated, "container": relContainer, "any": relAny,
}

type step struct {
	id   string
	cond *cond
	rel  relation
}

type sequence struct {
	within time.Duration
	steps  []step
	types  map[event.Type]bool
}

type Rule struct {
	Spec   RuleSpec
	sev    int
	cond   *cond
	seq    *sequence
	output []templatePart
	dedupe time.Duration
}

func exprOptions(asBool bool) []expr.Option {
	opts := []expr.Option{
		expr.Env(&Env{}),
		expr.Function("basename", func(p ...any) (any, error) { return basename(str(p[0])), nil }),
		expr.Function("prefixed", func(p ...any) (any, error) { return prefixed(str(p[0]), strs(p[1])), nil }),
		expr.Function("any_prefixed", func(p ...any) (any, error) { return anyPrefixed(strs(p[0]), strs(p[1])), nil }),
		expr.Function("in_cidr", func(p ...any) (any, error) { return inCIDR(str(p[0]), str(p[1])), nil }),
	}
	if asBool {
		opts = append(opts, expr.AsBool())
	}
	return opts
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func strs(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, i := range x {
			if s, ok := i.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (f *File) compileCond(src string) (*cond, error) {
	full, err := f.Expand(src)
	if err != nil {
		return nil, err
	}
	prog, err := expr.Compile(full, exprOptions(true)...)
	if err != nil {
		return nil, fmt.Errorf("%w\n  in: %s", err, full)
	}
	c := &cond{src: full, prog: prog, needSiblings: strings.Contains(full, "siblings")}
	if tree, err := parser.Parse(full); err == nil {
		c.types = topLevelTypes(tree.Node)
	}
	return c, nil
}

// topLevelTypes finds `type == "x"` / `type in [...]` among the top-level
// && terms, so a rule is only evaluated for the event types it can match.
func topLevelTypes(n ast.Node) map[event.Type]bool {
	var terms []ast.Node
	var flatten func(ast.Node)
	flatten = func(n ast.Node) {
		if b, ok := n.(*ast.BinaryNode); ok && (b.Operator == "&&" || b.Operator == "and") {
			flatten(b.Left)
			flatten(b.Right)
			return
		}
		terms = append(terms, n)
	}
	flatten(n)
	for _, t := range terms {
		b, ok := t.(*ast.BinaryNode)
		if !ok {
			continue
		}
		id, ok := b.Left.(*ast.IdentifierNode)
		if !ok || id.Value != "type" {
			continue
		}
		set := map[event.Type]bool{}
		switch r := b.Right.(type) {
		case *ast.StringNode:
			if b.Operator != "==" {
				continue
			}
			if et, ok := event.TypeByName(r.Value); ok {
				set[et] = true
			}
		case *ast.ArrayNode:
			if b.Operator != "in" {
				continue
			}
			for _, el := range r.Nodes {
				if s, ok := el.(*ast.StringNode); ok {
					if et, ok := event.TypeByName(s.Value); ok {
						set[et] = true
					}
				}
			}
		default:
			continue
		}
		if len(set) > 0 {
			return set
		}
	}
	return nil
}

// Compile turns the loaded file into rules. Every problem is reported.
func (f *File) Compile() ([]*Rule, []error) {
	var out []*Rule
	var errs []error
	seen := map[string]bool{}
	for _, rs := range f.Rules {
		if rs.Enabled != nil && !*rs.Enabled {
			continue
		}
		fail := func(err error) { errs = append(errs, fmt.Errorf("rule %s: %w", rs.ID, err)) }
		if rs.ID == "" || seen[rs.ID] {
			fail(fmt.Errorf("missing or duplicate id"))
			continue
		}
		seen[rs.ID] = true
		sev, ok := severities[rs.Severity]
		if !ok {
			fail(fmt.Errorf("bad severity %q", rs.Severity))
			continue
		}
		r := &Rule{Spec: rs, sev: sev, dedupe: 60 * time.Second}
		if rs.Dedupe != "" {
			d, err := time.ParseDuration(rs.Dedupe)
			if err != nil {
				fail(err)
				continue
			}
			r.dedupe = d
		}
		switch {
		case rs.Sequence != nil && rs.When != "":
			fail(fmt.Errorf("use either when or sequence"))
			continue
		case rs.Sequence != nil:
			seq, err := f.compileSeq(rs.Sequence)
			if err != nil {
				fail(err)
				continue
			}
			r.seq = seq
		case rs.When != "":
			c, err := f.compileCond(rs.When)
			if err != nil {
				fail(err)
				continue
			}
			r.cond = c
		default:
			fail(fmt.Errorf("no condition"))
			continue
		}
		tmpl := rs.Output
		if tmpl == "" {
			tmpl = rs.Name
		}
		parts, err := compileTemplate(tmpl)
		if err != nil {
			fail(err)
			continue
		}
		r.output = parts
		out = append(out, r)
	}
	return out, errs
}

func (f *File) compileSeq(s *SeqSpec) (*sequence, error) {
	within, err := time.ParseDuration(s.Within)
	if err != nil {
		return nil, fmt.Errorf("within: %w", err)
	}
	if len(s.Steps) < 2 {
		return nil, fmt.Errorf("a sequence needs at least two steps")
	}
	seq := &sequence{within: within, types: map[event.Type]bool{}}
	for i, st := range s.Steps {
		c, err := f.compileCond(st.When)
		if err != nil {
			return nil, fmt.Errorf("step %s: %w", st.ID, err)
		}
		rel, ok := relations[st.Relation]
		if !ok {
			return nil, fmt.Errorf("step %s: unknown relation %q", st.ID, st.Relation)
		}
		id := st.ID
		if id == "" {
			id = strconv.Itoa(i + 1)
		}
		seq.steps = append(seq.steps, step{id: id, cond: c, rel: rel})
		if c.types == nil {
			seq.types = nil
		} else if seq.types != nil {
			for t := range c.types {
				seq.types[t] = true
			}
		}
	}
	return seq, nil
}

// ---- output templates: "Shell {{proc.exe}} under {{parent.name}}" ----

type templatePart struct {
	lit  string
	prog *vm.Program
}

var reTmpl = regexp.MustCompile(`\{\{(.+?)\}\}`)

func compileTemplate(s string) ([]templatePart, error) {
	var parts []templatePart
	last := 0
	for _, m := range reTmpl.FindAllStringSubmatchIndex(s, -1) {
		parts = append(parts, templatePart{lit: s[last:m[0]]})
		prog, err := expr.Compile(strings.TrimSpace(s[m[2]:m[3]]), exprOptions(false)...)
		if err != nil {
			return nil, fmt.Errorf("output template: %w", err)
		}
		parts = append(parts, templatePart{prog: prog})
		last = m[1]
	}
	parts = append(parts, templatePart{lit: s[last:]})
	return parts, nil
}

// Watches converts the watch section into kernel filter entries.
type KernelWatch struct {
	Path   string
	Suffix bool
	ID     uint32
	Flags  uint32
}

func (f *File) KernelWatches() ([]KernelWatch, map[uint32]string, error) {
	var out []KernelWatch
	names := map[uint32]string{}
	for i, w := range f.Watch {
		id := uint32(i + 1)
		kw := KernelWatch{ID: id, Path: w.Path}
		if w.Suffix != "" {
			kw.Path, kw.Suffix = w.Suffix, true
		}
		if kw.Path == "" {
			return nil, nil, fmt.Errorf("watch entry %d has no path or suffix", i)
		}
		for _, on := range w.On {
			switch on {
			case "read":
				kw.Flags |= 0x1
			case "write":
				kw.Flags |= 0x2
			case "unix":
				kw.Flags |= 0x4
			default:
				return nil, nil, fmt.Errorf("watch %s: unknown trigger %q", kw.Path, on)
			}
		}
		if kw.Suffix && kw.Flags&^0x2 != 0 {
			return nil, nil, fmt.Errorf("watch suffix %s: suffixes only support `write`", kw.Path)
		}
		out = append(out, kw)
		names[id] = kw.Path
	}
	return out, names, nil
}
