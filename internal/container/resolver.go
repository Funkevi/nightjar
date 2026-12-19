// Package container maps the cgroup id the kernel reports to a container.
//
// On cgroup v2 the id bpf_get_current_cgroup_id() returns is the inode number
// of the cgroup's directory under /sys/fs/cgroup, so walking that tree gives
// id -> path, and the path names the runtime and container id:
//
//	/system.slice/docker-<64 hex>.scope                         Docker (systemd driver)
//	/docker/<64 hex>                                            Docker (cgroupfs driver)
//	/kubepods.slice/.../kubepods-pod<uid>.slice/cri-containerd-<id>.scope   Kubernetes
//
// Docker names and images are then fetched once per container over the Docker
// API socket.
package container

import (
	"context"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Info struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Image   string `json:"image,omitempty"`
	Runtime string `json:"runtime"`
	PodUID  string `json:"pod_uid,omitempty"`
}

var (
	reScope  = regexp.MustCompile(`(docker|cri-containerd|crio|libpod)-([0-9a-f]{64})\.scope`)
	reDocker = regexp.MustCompile(`/docker/([0-9a-f]{64})`)
	reBare   = regexp.MustCompile(`/([0-9a-f]{64})$`)
	rePod    = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})`)
)

type Resolver struct {
	mu       sync.Mutex
	root     string
	byCgroup map[uint64]*Info // nil value = host / not a container
	meta     map[string]*Info
	lastScan time.Time
	http     *http.Client
	sock     string
}

func NewResolver(cgroupRoot, dockerSock string) *Resolver {
	r := &Resolver{
		root:     cgroupRoot,
		byCgroup: map[uint64]*Info{},
		meta:     map[string]*Info{},
		sock:     dockerSock,
	}
	r.http = &http.Client{
		Timeout: 400 * time.Millisecond,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", dockerSock)
		}},
	}
	r.scan()
	return r
}

// Lookup returns the container for a cgroup id, or nil for the host.
func (r *Resolver) Lookup(cgid uint64) *Info {
	r.mu.Lock()
	defer r.mu.Unlock()
	if info, ok := r.byCgroup[cgid]; ok {
		return info
	}
	// A cgroup we haven't seen: a new container (or a new systemd unit).
	if time.Since(r.lastScan) > 200*time.Millisecond {
		r.scan()
		if info, ok := r.byCgroup[cgid]; ok {
			return info
		}
	}
	r.byCgroup[cgid] = nil
	return nil
}

func (r *Resolver) scan() {
	r.lastScan = time.Now()
	_ = filepath.WalkDir(r.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		var st syscall.Stat_t
		if syscall.Stat(p, &st) != nil {
			return nil
		}
		if _, known := r.byCgroup[st.Ino]; known && r.byCgroup[st.Ino] != nil {
			return nil
		}
		rel := strings.TrimPrefix(p, r.root)
		r.byCgroup[st.Ino] = r.fromPath(rel)
		return nil
	})
}

func (r *Resolver) fromPath(p string) *Info {
	var id, runtime string
	if m := reScope.FindAllStringSubmatch(p, -1); len(m) > 0 {
		last := m[len(m)-1] // nested (kind nodes): the innermost container wins
		id, runtime = last[2], last[1]
		if runtime == "cri-containerd" {
			runtime = "containerd"
		}
	} else if m := reDocker.FindStringSubmatch(p); m != nil {
		id, runtime = m[1], "docker"
	} else if m := reBare.FindStringSubmatch(p); m != nil && strings.Contains(p, "kubepods") {
		id, runtime = m[1], "containerd"
	}
	if id == "" {
		return nil
	}
	info := &Info{ID: id[:12], Runtime: runtime}
	if m := rePod.FindStringSubmatch(p); m != nil {
		info.PodUID = strings.ReplaceAll(m[1], "_", "-")
		info.Runtime = "kubernetes"
	}
	if runtime == "docker" {
		r.dockerMeta(id, info)
	}
	return info
}

func (r *Resolver) dockerMeta(id string, info *Info) {
	if m, ok := r.meta[id]; ok {
		info.Name, info.Image = m.Name, m.Image
		return
	}
	resp, err := r.http.Get("http://docker/containers/" + id + "/json")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var body struct {
		Name   string
		Config struct{ Image string }
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return
	}
	info.Name = strings.TrimPrefix(body.Name, "/")
	info.Image = body.Config.Image
	r.meta[id] = &Info{Name: info.Name, Image: info.Image}
}
