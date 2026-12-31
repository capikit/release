package release

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"aead.dev/minisign"
)

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.0.0", "v1.0.0", 0}, {"v1.0.1", "v1.0.0", 1}, {"1.2.0", "v1.10.0", -1},
		{"v2.0.0-rc.1", "v2.0.0", -1}, {"v2.0.0", "v2.0.0-rc.1", 1}, {"abc123-dirty", "v0.0.1", -1},
		// builds made between releases, as git describes them
		{"v0.1.0-7-g211d978", "v0.1.0", 1}, {"v0.1.0", "v0.1.0-7-g211d978", -1},
		{"v0.1.0-7-g211d978-dirty", "v0.1.0", 1}, {"v0.1.0-7-g211d978", "v0.1.1", -1},
		{"v0.1.0-7-g211d978", "v0.1.0-9-gabcdef0", -1}, {"v2.0.0-rc.1-3-gabc1234", "v2.0.0-rc.1", 1},
		{"v2.0.0-rc.1-3-gabc1234", "v2.0.0", -1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	for _, v := range []string{"v1", "latest", "v1.0.0; rm -rf /", "../v1.0.0"} {
		if Valid(v) {
			t.Errorf("%q accepted", v)
		}
	}
}

// The names that the build gives the files and the installer asks for.
func TestAsset(t *testing.T) {
	for _, c := range [][3]string{{"linux", "amd64", "tool_linux_amd64"}, {"linux", "arm64", "tool_linux_arm64"}, {"windows", "amd64", "tool_windows_amd64.exe"}} {
		if got := (Program{Name: "tool"}).Asset(c[0], c[1]); got != c[2] {
			t.Errorf("%s/%s: %s, want %s", c[0], c[1], got, c[2])
		}
	}
}

func newKey(t *testing.T) (string, minisign.PrivateKey) {
	t.Helper()
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub.String(), priv
}

// binary is one of a release: a shell script that prints its version.
func binary(version string) string { return "#!/bin/sh\necho tool " + version + "\n" }

func sumsOf(version string) []byte {
	h := sha256.Sum256([]byte(binary(version)))
	return []byte(hex.EncodeToString(h[:]) + "  " + Program{Name: "tool"}.Asset(runtime.GOOS, runtime.GOARCH) + "\n")
}

// github serves the releases of ana/tool. What is in files, by version/name,
// takes the place of the good one; "" is a file that is not there.
func github(t *testing.T, list string, files map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch path, _ := strings.CutPrefix(r.URL.Path, "/repos/ana/tool/releases"); path {
		case "", "/latest":
			fmt.Fprint(w, list)
			return
		}
		path, ok := strings.CutPrefix(r.URL.Path, "/ana/tool/releases/download/")
		if !ok {
			http.NotFound(w, r)
			return
		}
		text, changed := files[path]
		v, name, _ := strings.Cut(path, "/")
		switch {
		case changed && text != "":
			fmt.Fprint(w, text)
		case changed || name == SignatureFile:
			http.NotFound(w, r)
		case name == SumsFile:
			_, _ = w.Write(sumsOf(v))
		default:
			fmt.Fprint(w, binary(v))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func installed(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the binary")
	}
	target := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	return target
}

// Only what the key of the program signed, for this program and the version
// asked, is offered and installed.
func TestReleasesAreSigned(t *testing.T) {
	target := installed(t)
	pub, priv := newKey(t)
	_, other := newKey(t)
	asset := Program{Name: "tool"}.Asset(runtime.GOOS, runtime.GOARCH)
	sign := func(k minisign.PrivateKey, v, as string) string {
		return string(minisign.SignWithComments(k, sumsOf(v), as, "x"))
	}
	files := map[string]string{
		"v1.2.0/" + SignatureFile: sign(priv, "v1.2.0", "tool v1.2.0"),
		"v1.2.1/" + SignatureFile: sign(other, "v1.2.1", "tool v1.2.1"),
		"v1.2.2/" + SignatureFile: sign(priv, "v1.2.2", "tool v1.2.0"),
		"v1.2.3/" + SignatureFile: sign(priv, "v1.2.3", "another v1.2.3"),
		"v1.2.4/" + SignatureFile: sign(priv, "v1.2.4", "tool v1.2.4"),
		"v1.2.4/" + SumsFile:      strings.Replace(string(sumsOf("v1.2.4")), "tool_", "2222_", 1),
		"v1.2.5/" + SignatureFile: sign(priv, "v1.2.5", "tool v1.2.5"),
		"v1.2.5/" + asset:         binary("v1.2.5") + "# changed\n",
		"v1.2.6/" + SignatureFile: "not a signature",
		"v1.2.7/" + SignatureFile: sign(priv, "v1.2.7", ""),
	}
	srv := github(t, fmt.Sprintf(`[{"tag_name":"v1.3.0","assets":[{"name":"SHA256SUMS"}]},{"tag_name":"v1.2.0","assets":[{"name":%q}]}]`, SignatureFile), files)
	ctx := t.Context()
	c := &Client{Program: Program{Name: "tool", Repository: "ana/tool", Key: pub}, API: srv.URL, Download: srv.URL}
	if r, err := c.Latest(ctx); err != nil || r.Version != "v1.2.0" {
		t.Errorf("latest: %+v %v", r, err)
	}
	for _, x := range []struct{ what, version, want string }{
		{"the key of another", "v1.2.1", "not from tool's key"},
		{"another version", "v1.2.2", "belongs to another release"},
		{"another program", "v1.2.3", "belongs to another release"},
		{"sums that were changed", "v1.2.4", "not from tool's key"},
		{"a binary that was changed", "v1.2.5", "checksum mismatch"},
		{"what is not a signature", "v1.2.6", "not from tool's key"},
		{"a signature that does not say of what", "v1.2.7", "belongs to another release"},
		{"no signature", "v1.3.0", "is not signed"},
		{"not a version", "latest", "not a release version"},
	} {
		if err := c.Install(ctx, x.version, target); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", x.what, err)
		}
	}
	if b, _ := os.ReadFile(target); string(b) != "old" {
		t.Fatal("the binary was replaced")
	}
	if left, _ := os.ReadDir(filepath.Dir(target)); len(left) != 1 {
		t.Errorf("files left behind: %v", left)
	}
	if err := c.Install(ctx, "v1.2.0", target); err != nil {
		t.Error(err)
	}

	c.Key = "not a key"
	for what, err := range map[string]error{"install": c.Install(ctx, "v1.2.0", target), "latest": second(c.Latest(ctx)), "the list": second(c.Releases(ctx))} {
		if err == nil {
			t.Errorf("%s with a key that cannot be read", what)
		}
	}
	srv.Close()
	c.Key = ""
	if _, err := c.Latest(ctx); err == nil {
		t.Error("latest without the server")
	}
}

// One key signs for more than one program: what is of one is not of another.
func TestTheNameIsInTheSignature(t *testing.T) {
	pub, priv := newKey(t)
	tool, other := Program{Name: "tool", Key: pub}, Program{Name: "other", Key: pub}
	k, err := tool.PublicKey("")
	if err != nil {
		t.Fatal(err)
	}
	sums := sumsOf("v1.2.0")
	signature := minisign.SignWithComments(priv, sums, tool.SignedAs("1.2.0"), "x")
	if err := tool.VerifySums(k, "v1.2.0", sums, signature); err != nil {
		t.Error(err)
	}
	if err := other.VerifySums(k, "v1.2.0", sums, signature); err == nil || !strings.Contains(err.Error(), "another release (tool v1.2.0)") {
		t.Errorf("the release of one program was good for another: %v", err)
	}
}

func second[T any](_ T, err error) error { return err }

// The program's own repository asks for signatures however it is written;
// another one only with a key of its own.
func TestWhoNeedsASignature(t *testing.T) {
	pub, _ := newKey(t)
	theirs, _ := newKey(t)
	for repo, own := range map[string]bool{"": true, "ana/tool": true, "Ana/Tool": true, "bea/tool": false} {
		c := &Client{Program: Program{Name: "tool", Repository: "ana/tool", Key: pub}, Repository: repo}
		k, err := c.key()
		if err != nil || (k != nil) != own || (own && k.String() != pub) {
			t.Errorf("%q: key %v, %v", repo, k, err)
		}
		if want := map[bool]string{true: "ana/tool", false: repo}[own]; c.repo() != want {
			t.Errorf("%q: goes to %q", repo, c.repo())
		}
		c.Key = theirs
		if k, err := c.key(); err != nil || k == nil || k.String() != theirs {
			t.Errorf("%q with a key: %v, %v", repo, k, err)
		}
	}
}

// A program that forgets to say something is refused: without this, one with
// no key would take releases that nobody signed.
func TestAProgramSaysAll(t *testing.T) {
	target := installed(t)
	pub, _ := newKey(t)
	srv := github(t, `[{"tag_name":"v1.2.0"}]`, nil)
	for _, p := range []Program{{}, {Name: "tool", Repository: "ana/tool"}, {Name: "tool", Repository: "ana/tool", Key: " \n"},
		{Repository: "ana/tool", Key: pub}, {Name: "tool", Key: pub}} {
		for _, repo := range []string{"", "ana/tool"} {
			c := &Client{Program: p, Repository: repo, API: srv.URL, Download: srv.URL}
			for what, err := range map[string]error{"install": c.Install(t.Context(), "v1.2.0", target), "latest": second(c.Latest(t.Context())), "list": second(c.Releases(t.Context()))} {
				if err == nil || !strings.Contains(err.Error(), "does not say") {
					t.Errorf("%s of %+v: %v", what, p, err)
				}
			}
		}
	}
}

// another is a client of a repository that is not the program's, and has no key.
func another(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	pub, _ := newKey(t)
	return &Client{Program: Program{Name: "tool", Repository: "official/tool", Key: pub}, Repository: "ana/tool", API: srv.URL, Download: srv.URL}
}

func TestReleases(t *testing.T) {
	c := another(t, github(t, `[
		 {"tag_name":"v1.1.0","name":"one one"},
		 {"tag_name":"v1.3.0-rc.1","prerelease":true},
		 {"tag_name":"v1.2.0","name":"one two"},
		 {"tag_name":"v9.0.0","draft":true},
		 {"tag_name":"nightly"},
		 {"tag_name":"v1.0.0"}]`, nil))
	list, err := c.Releases(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range list {
		got = append(got, r.Version)
	}
	if strings.Join(got, " ") != "v1.2.0 v1.1.0 v1.0.0" {
		t.Fatalf("releases: %v", got)
	}
}

func TestLatestOfAnotherRepository(t *testing.T) {
	c := another(t, github(t, `{"tag_name":"v1.2.0","name":"Release","body":"notes","html_url":"https://example.test/r"}`, nil))
	if r, err := c.Latest(t.Context()); err != nil || r.Version != "v1.2.0" || r.Notes != "notes" || r.URL == "" {
		t.Errorf("%+v %v", r, err)
	}
	c = another(t, github(t, `{"tag_name":"nightly"}`, nil))
	if _, err := c.Latest(t.Context()); err == nil || !strings.Contains(err.Error(), "unexpected tag") {
		t.Error(err)
	}
	c.Repository = "ana/none"
	if _, err := c.Latest(t.Context()); err == nil || !strings.Contains(err.Error(), "no published release") {
		t.Error(err)
	}
}

func TestInstallTellsItsSteps(t *testing.T) {
	target := installed(t)
	c := another(t, github(t, "", map[string]string{"v1.2.1/" + Program{Name: "tool"}.Asset(runtime.GOOS, runtime.GOARCH): binary("v1.2.1") + "# changed\n"}))
	var steps []string
	var last Step
	c.Progress = func(s Step) {
		if len(steps) == 0 || steps[len(steps)-1] != s.Name {
			steps = append(steps, s.Name)
		}
		if s.Name == StepDownload {
			last = s
		}
	}
	if err := c.Install(t.Context(), "v1.2.0", target); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(steps, " "); got != "checksums download verify try replace" {
		t.Errorf("steps: %s", got)
	}
	if size := int64(len(binary("v1.2.0"))); last.Done != size || last.Total != size || !strings.HasPrefix(last.File, "tool_") {
		t.Errorf("the end of the download: %+v, of %d bytes", last, size)
	}
	steps = nil
	if err := c.Install(t.Context(), "v1.2.1", target); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("a changed binary: %v", err)
	}
	if got := strings.Join(steps, " "); got != "checksums download verify" {
		t.Errorf("steps of a changed binary: %s", got)
	}
	if b, _ := os.ReadFile(target); string(b) != binary("v1.2.0") {
		t.Fatal("target changed")
	}
}

// The steps one by one, for a program that says or asks something in between.
func TestStepByStep(t *testing.T) {
	target := installed(t)
	c := another(t, github(t, "", map[string]string{"v1.2.1/" + SumsFile: "abc  other\n"}))
	ctx := t.Context()
	if _, err := c.Fetch(ctx, Sum{}, target, nil); err == nil || !strings.Contains(err.Error(), "not checked") {
		t.Errorf("downloaded without checking: %v", err)
	}
	if _, err := c.Check(ctx, "v1.2.1"); err == nil || !strings.Contains(err.Error(), "has no tool_") {
		t.Errorf("a release without this platform: %v", err)
	}
	want, err := c.Check(ctx, "v1.2.0")
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	path, err := c.Fetch(ctx, want, target, func(r io.Reader, n int64) io.Reader { total = n; return r })
	if err != nil || filepath.Dir(path) != filepath.Dir(target) || total != int64(len(binary("v1.2.0"))) {
		t.Fatalf("%q, %d bytes: %v", path, total, err)
	}
	if err := Try(ctx, path, "v1.2.0"); err != nil {
		t.Error(err)
	}
	if err := Replace(path, target); err != nil {
		t.Error(err)
	}
	if _, err := c.Fetch(ctx, want, filepath.Join(target, "none", "tool"), nil); err == nil {
		t.Error("downloaded to a folder that is not there")
	}
}

func TestTry(t *testing.T) {
	path := installed(t)
	for text, ok := range map[string]bool{"echo v1.2.3": true, "echo 1.2.3": true, "echo tool v1.2.3": true,
		"echo v1.2.30": false, "echo v1.2.3-rc.1": false, "echo": false, "echo v1.2.3; exit 1": false} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := Try(t.Context(), path, "v1.2.3"); (err == nil) != ok {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func TestFile(t *testing.T) {
	c := another(t, github(t, "", map[string]string{"list/birds": "wren", "list/none": ""}))
	if b, err := c.File(t.Context(), "list", "birds", 4); err != nil || string(b) != "wren" {
		t.Errorf("%q %v", b, err)
	}
	if _, err := c.File(t.Context(), "list", "birds", 3); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("more than the limit: %v", err)
	}
	if _, err := c.File(t.Context(), "list", "none", 4); !errors.Is(err, ErrMissing) {
		t.Errorf("a file that is not there: %v", err)
	}
}

// An update keeps the binary it replaces, and Rollback puts it back.
func TestInstallKeepsPreviousAndRollsBack(t *testing.T) {
	target := installed(t)
	c := another(t, github(t, "", nil))
	if err := c.Install(context.Background(), "v1.2.0", target); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != binary("v1.2.0") {
		t.Fatalf("target is not the new release: %q", b)
	}
	if err := Rollback(target); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "old" {
		t.Fatalf("after rollback: %q", b)
	}
	if err := Rollback(target); err == nil {
		t.Fatal("a second rollback has nothing to put back and must say so")
	}
	var names []string
	left, _ := os.ReadDir(filepath.Dir(target))
	for _, f := range left {
		names = append(names, f.Name())
	}
	if !slices.Equal(names, []string{"tool"}) {
		t.Errorf("files left behind: %v", names)
	}
	if err := c.Install(t.Context(), "v1.2.0", filepath.Join(filepath.Dir(target), "none")); err == nil || !strings.Contains(err.Error(), "keep the installed binary") {
		t.Errorf("nothing to keep: %v", err)
	}
}
