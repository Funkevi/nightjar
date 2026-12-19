package rules

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/expr-lang/expr/vm"

	"github.com/Funkevi/nightjar/internal/event"
)

// Lineage answers process-relationship questions for sequence relations.
type Lineage interface {
	IsSelfOrDescendant(pid, anc uint32) bool
	Related(a, b uint32) bool
}

type ProcSummary struct {
	Pid      int    `json:"pid"`
	PPid     int    `json:"ppid"`
	Name     string `json:"name"`
	Exe      string `json:"exe"`
	Cmdline  string `json:"cmdline"`
	UID      int    `json:"uid"`
	EUID     int    `json:"euid"`
	Ancestry string `json:"ancestry"`
}

type ChainStep struct {
	Step  string    `json:"step"`
	Time  time.Time `json:"time"`
	Pid   int       `json:"pid"`
	Comm  string    `json:"comm"`
	Event string    `json:"event"`
}

type Alert struct {
	Time      time.Time     `json:"time"`
	RuleID    string        `json:"rule_id"`
	Rule      string        `json:"rule"`
	Severity  string        `json:"severity"`
	Mitre     []string      `json:"mitre,omitempty"`
	Message   string        `json:"message"`
	Event     string        `json:"event"`
	Process   ProcSummary   `json:"process"`
	Container *ContainerEnv `json:"container,omitempty"`
	Chain     []ChainStep   `json:"chain,omitempty"`
}

type partial struct {
	next     int
	start    time.Time
	firstPid uint32
	lastPid  uint32
	cont     string
	chain    []ChainStep
}

const maxPartials = 2048

type Engine struct {
	single   map[event.Type][]*Rule
	anyType  []*Rule
	seqs     []*Rule
	partials map[*Rule][]*partial
	last     map[string]time.Time
	lineage  Lineage
	vm       vm.VM
	sibling  map[event.Type]bool

	Rules      []*Rule
	Evaluated  uint64
	EvalErrors uint64
	Fired      map[string]int
	Suppressed map[string]int
}

func NewEngine(rules []*Rule, lineage Lineage) *Engine {
	e := &Engine{
		single: map[event.Type][]*Rule{}, partials: map[*Rule][]*partial{},
		last: map[string]time.Time{}, lineage: lineage, sibling: map[event.Type]bool{},
		Rules: rules, Fired: map[string]int{}, Suppressed: map[string]int{},
	}
	allTypes := []event.Type{event.Exec, event.Fork, event.Exit, event.Connect, event.Open,
		event.Ptrace, event.Dup, event.Syscall, event.CPU}
	markSib := func(c *cond) {
		if !c.needSiblings {
			return
		}
		for _, t := range allTypes {
			if c.appliesTo(t) {
				e.sibling[t] = true
			}
		}
	}
	for _, r := range rules {
		if r.seq != nil {
			e.seqs = append(e.seqs, r)
			for _, s := range r.seq.steps {
				markSib(s.cond)
			}
			continue
		}
		markSib(r.cond)
		if r.cond.types == nil {
			e.anyType = append(e.anyType, r)
			continue
		}
		for t := range r.cond.types {
			e.single[t] = append(e.single[t], r)
		}
	}
	return e
}

// NeedSiblings tells the env builder whether any rule for this event type
// reads `siblings` (the only Env field that costs a scan to fill).
func (e *Engine) NeedSiblings(t event.Type) bool { return e.sibling[t] }

// Interested reports whether any rule could look at this event type.
func (e *Engine) Interested(t event.Type) bool {
	if len(e.single[t]) > 0 || len(e.anyType) > 0 {
		return true
	}
	for _, r := range e.seqs {
		if r.seq.types == nil || r.seq.types[t] {
			return true
		}
	}
	return false
}

func (e *Engine) eval(c *cond, env *Env) bool {
	e.Evaluated++
	out, err := e.vm.Run(c.prog, env)
	if err != nil {
		e.EvalErrors++
		return false
	}
	b, _ := out.(bool)
	return b
}

func (e *Engine) render(r *Rule, env *Env) string {
	var sb strings.Builder
	for _, p := range r.output {
		if p.prog == nil {
			sb.WriteString(p.lit)
			continue
		}
		v, err := e.vm.Run(p.prog, env)
		if err != nil {
			sb.WriteString("?")
			continue
		}
		switch x := v.(type) {
		case []string:
			sb.WriteString(strings.Join(x, " "))
		default:
			fmt.Fprint(&sb, x)
		}
	}
	return sb.String()
}

func stepOf(id string, env *Env) ChainStep {
	return ChainStep{Step: id, Time: env.time, Pid: env.Proc.Pid, Comm: env.Proc.Name, Event: env.ev.Summary()}
}

// Process evaluates every applicable rule against one event.
func (e *Engine) Process(env *Env) []*Alert {
	t := env.ev.Type
	var alerts []*Alert
	for _, list := range [][]*Rule{e.single[t], e.anyType} {
		for _, r := range list {
			if e.eval(r.cond, env) {
				if a := e.fire(r, env, nil); a != nil {
					alerts = append(alerts, a)
				}
			}
		}
	}
	for _, r := range e.seqs {
		if r.seq.types != nil && !r.seq.types[t] {
			continue
		}
		if a := e.advance(r, env); a != nil {
			alerts = append(alerts, a)
		}
	}
	return alerts
}

func (e *Engine) related(rel relation, p *partial, env *Env) bool {
	pid := uint32(env.Proc.Pid)
	switch rel {
	case relSameProcess:
		return pid == p.lastPid
	case relLineage:
		return e.lineage.IsSelfOrDescendant(pid, p.lastPid)
	case relRelated:
		return e.lineage.Related(pid, p.lastPid)
	case relContainer:
		return env.Container.ID == p.cont
	}
	return true
}

func (e *Engine) advance(r *Rule, env *Env) *Alert {
	steps := r.seq.steps
	now := env.time
	ps := e.partials[r]
	kept := ps[:0]
	for _, p := range ps {
		if now.Sub(p.start) <= r.seq.within {
			kept = append(kept, p)
		}
	}
	ps = kept

	var done *partial
	for _, p := range ps {
		st := steps[p.next]
		if !st.cond.appliesTo(env.ev.Type) || !e.related(st.rel, p, env) || !e.eval(st.cond, env) {
			continue
		}
		p.chain = append(p.chain, stepOf(st.id, env))
		p.lastPid = uint32(env.Proc.Pid)
		p.next++
		if p.next == len(steps) {
			done = p
			break
		}
	}
	if done != nil {
		kept := ps[:0]
		for _, p := range ps {
			if p.firstPid != done.firstPid {
				kept = append(kept, p)
			}
		}
		e.partials[r] = kept
		return e.fire(r, env, done.chain)
	}

	first := steps[0]
	if first.cond.appliesTo(env.ev.Type) && e.eval(first.cond, env) {
		pid := uint32(env.Proc.Pid)
		refreshed := false
		for _, p := range ps {
			if p.next == 1 && p.firstPid == pid {
				p.start = now
				p.chain[0] = stepOf(first.id, env)
				refreshed = true
				break
			}
		}
		if !refreshed {
			if len(ps) >= maxPartials {
				ps = ps[1:]
			}
			ps = append(ps, &partial{
				next: 1, start: now, firstPid: pid, lastPid: pid, cont: env.Container.ID,
				chain: []ChainStep{stepOf(first.id, env)},
			})
		}
	}
	e.partials[r] = ps
	return nil
}

func (e *Engine) fire(r *Rule, env *Env, chain []ChainStep) *Alert {
	key := r.Spec.ID + "|" + env.Container.ID + "|" + env.Proc.Exe + "|" + env.Proc.Cmdline
	if last, ok := e.last[key]; ok && env.time.Sub(last) < r.dedupe {
		e.Suppressed[r.Spec.ID]++
		return nil
	}
	e.last[key] = env.time
	if len(e.last) > 50000 { // bound memory on long runs
		for k, v := range e.last {
			if env.time.Sub(v) > time.Hour {
				delete(e.last, k)
			}
		}
	}
	e.Fired[r.Spec.ID]++
	a := &Alert{
		Time: env.time, RuleID: r.Spec.ID, Rule: r.Spec.Name, Severity: r.Spec.Severity,
		Mitre: r.Spec.Mitre, Message: e.render(r, env), Event: env.ev.Summary(),
		Process: ProcSummary{
			Pid: env.Proc.Pid, PPid: env.Proc.PPid, Name: env.Proc.Name, Exe: env.Proc.Exe,
			Cmdline: env.Proc.Cmdline, UID: env.Proc.UID, EUID: env.Proc.EUID, Ancestry: env.Ancestry(),
		},
		Chain: chain,
	}
	if env.Container.ID != "" {
		c := env.Container
		a.Container = &c
	}
	return a
}

// Partials reports how many sequences are in flight, per rule.
func (e *Engine) Partials() map[string]int {
	out := map[string]int{}
	for r, ps := range e.partials {
		if len(ps) > 0 {
			out[r.Spec.ID] = len(ps)
		}
	}
	return out
}

// Summary lists rule counts for the start-up banner.
func Summary(rules []*Rule) string {
	var single, seq int
	bySev := map[string]int{}
	for _, r := range rules {
		if r.seq != nil {
			seq++
		} else {
			single++
		}
		bySev[r.Spec.Severity]++
	}
	keys := make([]string, 0, len(bySev))
	for k := range bySev {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return severities[keys[i]] > severities[keys[j]] })
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, bySev[k]))
	}
	return fmt.Sprintf("%d rules (%d single-event, %d sequences; %s)", len(rules), single, seq, strings.Join(parts, " "))
}
