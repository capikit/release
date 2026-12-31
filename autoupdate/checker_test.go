package autoupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/capikit/release"
)

// tool is a program whose releases are taken from another repository, o/r, that
// signs nothing: signatures have their tests in the package release.
var tool = release.Program{Name: "tool", Repository: "official/tool", Key: "not used"}

// fakeRelease serves a release whose binary is a shell script printing its
// version, and counts how many times it was looked for.
func fakeRelease(t *testing.T, version string) *release.Client {
	t.Helper()
	bin := fmt.Sprintf("#!/bin/sh\necho tool %s\n", version)
	sum := sha256.Sum256([]byte(bin))
	asset := tool.Asset(runtime.GOOS, runtime.GOARCH)
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/o/r/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":%q,"name":"Release","body":"notes","html_url":"https://example.test/r"}`, version)
	})
	mux.HandleFunc("/o/r/releases/download/"+version+"/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(sum[:]), asset)
	})
	mux.HandleFunc("/o/r/releases/download/"+version+"/"+asset, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, bin) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &release.Client{Program: tool, Repository: "o/r", API: srv.URL, Download: srv.URL}
}

// The list is asked for once every few minutes, or when it is forced.
func TestReleasesAreKept(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		fmt.Fprint(w, `[{"tag_name":"v1.1.0"}]`)
	}))
	defer srv.Close()
	k := &Checker{Client: &release.Client{Program: tool, Repository: "o/r", API: srv.URL}}
	for i, c := range []struct {
		force bool
		calls int
	}{{false, 1}, {false, 1}, {true, 2}} {
		if list, err := k.Releases(t.Context(), c.force); err != nil || len(list) != 1 || calls != c.calls {
			t.Fatalf("%d: %v, %d calls, %v", i, list, calls, err)
		}
	}
	srv.Close()
	if _, err := k.Releases(t.Context(), true); err == nil {
		t.Error("no server, no error")
	}
	if st := k.Status(t.Context(), true); st.Error == "" || st.CheckedAt == nil {
		t.Errorf("status without the server: %+v", st)
	}
}

func TestInstallAndRequest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the binary")
	}
	c := fakeRelease(t, "v1.2.0")
	dir := t.TempDir()
	target := filepath.Join(dir, "tool")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	k := &Checker{Client: c, Current: "v1.1.0", RequestFile: filepath.Join(dir, "update", "request")}
	st := k.Status(context.Background(), true)
	if !st.Available || st.Latest.Version != "v1.2.0" || !st.CanApply {
		t.Fatalf("status: %+v", st)
	}
	if err := k.Request("v1.0.0"); err == nil {
		t.Fatal("an older version was requested")
	}
	if err := k.Request("v1.2.0"); err != nil {
		t.Fatal(err)
	}
	if st := k.Status(context.Background(), false); st.Pending != "v1.2.0" {
		t.Fatalf("pending: %+v", st)
	}
	got, err := ApplyRequest(context.Background(), c, k.RequestFile, "v1.1.0", target)
	if err != nil || got != "v1.2.0" {
		t.Fatalf("apply: %q %v", got, err)
	}
	if b, _ := os.ReadFile(target); !strings.Contains(string(b), "v1.2.0") {
		t.Fatalf("binary not replaced: %q", b)
	}
	if _, err := os.Stat(k.RequestFile); !os.IsNotExist(err) {
		t.Fatal("request file left behind")
	}
	// Nothing requested: nothing to do.
	if got, err := ApplyRequest(context.Background(), c, k.RequestFile, "v1.2.0", target); got != "" || err != nil {
		t.Fatalf("empty request: %q %v", got, err)
	}
}

func TestApplyRequestRefuses(t *testing.T) {
	dir := t.TempDir()
	req := filepath.Join(dir, "request")
	c := &release.Client{Program: tool, API: "http://127.0.0.1:1", Download: "http://127.0.0.1:1"}
	for _, body := range []string{"v1.0.0", "not-a-version", strings.Repeat("v", 200)} {
		os.WriteFile(req, []byte(body), 0o640)
		if _, err := ApplyRequest(context.Background(), c, req, "v1.1.0", filepath.Join(dir, "bin")); err == nil {
			t.Errorf("%q accepted", body[:min(len(body), 20)])
		}
	}
	secret := filepath.Join(dir, "secret")
	os.WriteFile(secret, []byte("v9.9.9"), 0o600)
	os.Symlink(secret, req)
	if _, err := ApplyRequest(context.Background(), c, req, "v1.1.0", filepath.Join(dir, "bin")); err == nil {
		t.Error("a symlinked request was followed")
	}
}

func TestIsServer(t *testing.T) {
	dir := t.TempDir()
	m := Machine{Name: "tool", Executable: filepath.Join(dir, "home", "bin", "tool"), ServiceBinary: filepath.Join(dir, "opt", "bin", "tool"),
		Units: []string{filepath.Join(dir, "tool.service")}, DataDirs: []string{filepath.Join(dir, "data")}}
	if ok, why := m.IsServer(); ok {
		t.Fatalf("a laptop taken for a server: %s", why)
	}
	// the running binary is the service's
	s := m
	s.Executable = s.ServiceBinary
	if ok, _ := s.IsServer(); !ok {
		t.Error("the service's binary was not recognised")
	}
	// a unit is installed
	os.WriteFile(m.Units[0], []byte("[Unit]"), 0o644)
	if ok, why := m.IsServer(); !ok || !strings.Contains(why, "unit") {
		t.Errorf("unit: %v %s", ok, why)
	}
	os.Remove(m.Units[0])
	// a data_dir holds a database
	os.MkdirAll(m.DataDirs[0], 0o755)
	os.WriteFile(filepath.Join(m.DataDirs[0], "tool.db"), nil, 0o600)
	if ok, why := m.IsServer(); !ok || !strings.Contains(why, "database") {
		t.Errorf("data_dir: %v %s", ok, why)
	}
}

func TestThisMachine(t *testing.T) {
	m := ThisMachine("tool", "/srv/tool")
	if m.Name != "tool" || m.ServiceBinary != "/opt/tool/bin/tool" || len(m.Units) != 3 || m.Units[0] != "/etc/systemd/system/tool.service" || m.Executable == "" {
		t.Errorf("%+v", m)
	}
	if got := strings.Join(m.DataDirs, " "); got != "/opt/tool/data /srv/tool" {
		t.Errorf("data folders: %s", got)
	}
	if ok, why := m.IsServer(); ok {
		t.Errorf("a machine without the program is a server: %s", why)
	}
}

// The copy comes first: without it nothing is asked for.
func TestRequestWithBackup(t *testing.T) {
	ctx := context.Background()
	k := &Checker{Client: &release.Client{}, Current: "v1.1.0", RequestFile: filepath.Join(t.TempDir(), "update", "request")}
	calls := 0
	bad := func(context.Context) (string, error) { calls++; return "", errors.New("disk full") }
	if name, err := k.RequestWithBackup(ctx, "v1.2.0", bad); err == nil || name != "" || !strings.Contains(err.Error(), "disk full") || !strings.Contains(err.Error(), "nothing was installed") {
		t.Errorf("a failed backup: %q %v", name, err)
	}
	if _, err := os.Stat(k.RequestFile); !os.IsNotExist(err) {
		t.Error("the version was asked for without a backup")
	}
	if _, err := k.RequestWithBackup(ctx, "v1.0.0", bad); err == nil || calls != 1 {
		t.Errorf("a version that cannot be installed made a backup: %v, %d", err, calls)
	}
	good := func(context.Context) (string, error) {
		if _, err := os.Stat(k.RequestFile); err == nil {
			t.Error("the request came before the backup")
		}
		return "b.tar.gz", nil
	}
	if name, err := k.RequestWithBackup(ctx, "v1.2.0", good); err != nil || name != "b.tar.gz" {
		t.Errorf("%q %v", name, err)
	}
	if b, _ := os.ReadFile(k.RequestFile); strings.TrimSpace(string(b)) != "v1.2.0" {
		t.Errorf("request: %q", b)
	}
}
