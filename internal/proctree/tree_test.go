package proctree

import (
	"os"
	"testing"
	"time"

	"github.com/Funkevi/nightjar/internal/event"
)

func TestSeedReadsSelf(t *testing.T) {
	tr := New(time.Second)
	if n := tr.Seed(); n == 0 {
		t.Fatal("seeded no processes")
	}
	me := tr.Get(uint32(os.Getpid()))
	if me == nil {
		t.Fatal("own process missing after seed")
	}
	if me.Exe == "" || len(me.Args) == 0 || me.Comm == "" {
		t.Fatalf("incomplete seed entry: %+v", me)
	}
	if me.PPid != uint32(os.Getppid()) {
		t.Fatalf("ppid %d, want %d", me.PPid, os.Getppid())
	}
}

func TestSeedDump(t *testing.T) {
	if os.Getenv("NJ_DUMP") == "" {
		t.Skip("set NJ_DUMP=1 to list seeded processes")
	}
	tr := New(time.Second)
	tr.Seed()
	for pid, p := range tr.procs {
		t.Logf("%d ppid=%d comm=%q exe=%q args=%q", pid, p.PPid, p.Comm, p.Exe, p.Args)
	}
}

func ev(t event.Type, pid, ppid uint32) *event.Event {
	return &event.Event{Type: t, Pid: pid, PPid: ppid, Comm: "x", Time: time.Now()}
}

func TestLineageAndReap(t *testing.T) {
	tr := New(time.Millisecond)
	// 100 (web) -> fork 101 -> exec sh ; 101 forks 102 -> exec bash
	tr.Apply(&event.Event{Type: event.Exec, Pid: 100, PPid: 1, Comm: "apache2", Time: time.Now(),
		Exec: &event.ExecData{Exe: "/usr/sbin/apache2", Args: []string{"apache2"}}})
	f := ev(event.Fork, 100, 1)
	f.Fork = &event.ForkData{Child: 101}
	tr.Apply(f)
	tr.Apply(&event.Event{Type: event.Exec, Pid: 101, PPid: 100, Comm: "sh", Time: time.Now(),
		Exec: &event.ExecData{Exe: "/usr/bin/dash", Args: []string{"sh", "-c", "id"}}})
	f2 := ev(event.Fork, 101, 100)
	f2.Fork = &event.ForkData{Child: 102}
	tr.Apply(f2)
	bash := tr.Apply(&event.Event{Type: event.Exec, Pid: 102, PPid: 101, Comm: "bash", Time: time.Now(),
		Exec: &event.ExecData{Exe: "/usr/bin/bash", Args: []string{"bash", "-i"}}})

	anc := tr.Ancestors(bash, 10)
	if len(anc) < 2 || anc[0].Comm != "sh" || anc[1].Comm != "apache2" {
		t.Fatalf("ancestors wrong: %v", names(anc))
	}
	if !tr.IsSelfOrDescendant(102, 100) || tr.IsSelfOrDescendant(100, 102) {
		t.Fatal("descendant check wrong")
	}

	// The intermediate shell exits; lineage must survive while 102 lives.
	ex := ev(event.Exit, 101, 100)
	ex.Exit = &event.ExitData{}
	tr.Apply(ex)
	time.Sleep(5 * time.Millisecond)
	tr.Reap(time.Now())
	if got := names(tr.Ancestors(tr.Get(102), 10)); len(got) < 2 || got[1] != "apache2" {
		t.Fatalf("lineage lost after parent exit: %v", got)
	}

	// Once 102 exits too, both are reaped.
	ex2 := ev(event.Exit, 102, 101)
	ex2.Exit = &event.ExitData{}
	tr.Apply(ex2)
	time.Sleep(5 * time.Millisecond)
	tr.Reap(time.Now())
	if tr.Get(101) != nil || tr.Get(102) != nil {
		t.Fatal("exited processes not reaped")
	}
}

func TestSiblingsRelated(t *testing.T) {
	tr := New(time.Second)
	for _, c := range []uint32{11, 12} {
		f := ev(event.Fork, 10, 1)
		f.Fork = &event.ForkData{Child: c}
		tr.Apply(f)
	}
	if !tr.Related(11, 12) {
		t.Fatal("pipeline siblings should be related")
	}
	if tr.Related(11, 999) {
		t.Fatal("unknown pid should not be related")
	}
}

func names(ps []*Proc) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Comm
	}
	return out
}
