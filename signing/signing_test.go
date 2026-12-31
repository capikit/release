package signing

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aead.dev/minisign"

	"github.com/capikit/release"
)

const (
	password  = "a long made-up one"
	publicKey = "internal/release.pub"
	installer = "deploy/setup.sh"
)

// say answers what is asked, in order.
func say(answers ...string) asker {
	return func(context.Context, string) (string, error) { a := answers[0]; answers = answers[1:]; return a, nil }
}

func nobody(context.Context, string) (string, error) {
	return "", errors.New("a password was asked for")
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(text), 0o644)); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func missing(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, fs.ErrNotExist)
}

func wants(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Errorf("got %v, want %q", err, text)
	}
}

// github takes the place of gh, and leaves git and the builds as they are, on
// folders of the test.
type github struct {
	releases map[string]map[string]string
	calls    []string // what changed something
	broken   string   // the command that fails
	git      string   // the one of git that fails, as git does: not with 1
}

func (g *github) run(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	if args[0] == "git" && args[1] == g.git {
		args = []string{"sh", "-c", "echo fatal: git is broken >&2; exit 128"}
	}
	if args[0] != "gh" {
		return system{}.run(ctx, dir, env, args...)
	}
	if n := len(args); args[1] != "release" || !slices.Equal(args[n-2:], []string{"--repo", "ana/tool"}) {
		return "", fmt.Errorf("not expected: %q", args)
	}
	verb, tag, rest := args[2], args[3], args[4:len(args)-2]
	if verb == g.broken {
		return "", errors.New("no network")
	}
	files, ok := g.releases[tag]
	if !ok && verb != "create" {
		return "", errors.New("release not found")
	}
	switch verb {
	case "view":
		return strings.Join(slices.Sorted(maps.Keys(files)), "\n") + "\n", nil
	case "download":
		return "", os.WriteFile(filepath.Join(rest[3], rest[1]), []byte(files[rest[1]]), 0o644)
	case "create":
		g.releases[tag] = map[string]string{}
		g.calls = append(g.calls, "create "+tag+" "+strings.Join(rest[:2], " "))
	case "edit":
		g.calls = append(g.calls, "edit "+tag+" "+strings.Join(rest, " "))
	case "upload":
		clobber := rest[len(rest)-1] == "--clobber"
		if clobber {
			rest = rest[:len(rest)-1]
		}
		for _, path := range rest {
			b, err := os.ReadFile(path)
			name := filepath.Base(path)
			if _, there := files[name]; err != nil || there && !clobber {
				return "", errors.Join(err, errors.New("it is there already"))
			}
			files[name] = string(b)
			g.calls = append(g.calls, "upload "+tag+" "+name)
		}
	}
	return "", nil
}

// gitIn runs git for the test, as somebody.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	args = append([]string{"git", "-c", "user.name=Ana", "-c", "user.email=ana@example.com"}, args...)
	out, err := system{}.run(t.Context(), dir, os.Environ(), args...)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

const sums = "abc  tool_linux_amd64\n"

// shop is a repository with the version v1.2.3 published, and its command. The
// key is open already.
func shop(t *testing.T) (*job, *github, signer, *bytes.Buffer) {
	t.Helper()
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("MAKEFLAGS", "-n")
	origin, root := filepath.Join(t.TempDir(), "origin.git"), t.TempDir()
	write(t, root+"/go.mod", "module tool\n\ngo 1.27.4\n")
	write(t, root+"/birds.txt", "wren")
	git := func(args ...string) { t.Helper(); gitIn(t, root, args...) }
	git("init", "-q", "-b", "main")
	git("init", "-q", "--bare", origin)
	git("remote", "add", "origin", origin)
	git("add", ".")
	git("commit", "-q", "-m", "first")
	git("push", "-q", "origin", "main", "main:refs/tags/v1.2.3", "main:refs/tags/v1.2.4-rc.1")

	public, private, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := signer{private, public}
	g := &github{releases: map[string]map[string]string{
		"v1.2.3": {release.SumsFile: sums}, "v1.2.4-rc.1": {release.SumsFile: sums}, "v1.2.5": {}, "v1.2.6": {release.SumsFile: "x\n"}, "v1.2.7": {release.SumsFile: sums}}}
	var out bytes.Buffer
	j := newJob(Tool{
		Program: release.Program{Name: "tool", Repository: "ana/tool", Key: public.String()}, PublicKey: publicKey,
		KeyFile: "family/release.key", Variable: "TOOL_KEY",
		Prepare: [][]string{{"sh", "-c", "test -z \"$MAKEFLAGS\" && echo $GOTOOLCHAIN > go"}, {"sh", "-c", "echo $VERSION > version"}},
		Build:   []string{"sh", "-c", "grep -qx go1.27.4 go && grep -qx $VERSION version && mkdir -p dist/release && printf 'abc  tool_linux_amd64\\n' > dist/release/SHA256SUMS"},
	}, g, nobody, &screen{out: &out})
	j.root = root
	t.Chdir(root)
	t.Setenv("TOOL_KEY", root+"/birds.txt") // some file: the tests that open one say which
	j.open = func(context.Context) (signer, error) { return s, nil }
	t.Cleanup(func() {
		if left, _ := os.ReadDir(temp); len(left) > 0 {
			t.Errorf("left behind: %v", left)
		}
		if trees, _ := os.ReadDir(root + "/.git/worktrees"); len(trees) > 0 {
			t.Errorf("git still knows the copy: %v", trees)
		}
	})
	return j, g, s, &out
}

// The whole way: the key is made once and opens with its password, and what it
// signs is taken. Making or opening a key takes seconds and 1 GB, so this is the
// only test that does it.
func TestFromTheKeyToTheFiles(t *testing.T) {
	j, g, _, out := shop(t)
	config := t.TempDir()
	t.Setenv("TOOL_KEY", "")
	t.Setenv("XDG_CONFIG_HOME", config)
	j.open = j.openKey
	j.AlsoIn = []Place{{File: installer, Pattern: `TOOL_PUBLIC_KEY:-([^}]+)}`}}
	write(t, publicKey, "the one before")
	write(t, installer, "# a\nkey=${TOOL_PUBLIC_KEY:-old}\necho ${TOOL_PUBLIC_KEY:-old}\n")
	if err := os.Chmod(installer, 0o755); err != nil {
		t.Fatal(err)
	}
	do := func(ask asker, args ...string) error { j.ask = ask; return j.do(t.Context(), args) }

	if err := do(say(password, password), "new-key"); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(config, "family/release.key")
	if st, err := os.Stat(key); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the key is not where it should be, for its owner alone: %v %v", st, err)
	}
	for _, text := range []string{key, "do not delete it", "password manager", publicKey, installer, "installed again"} {
		if !strings.Contains(out.String(), text) {
			t.Errorf("it does not say %q:\n%s", text, out)
		}
	}
	made := read(t, key)
	wants(t, do(nobody, "new-key"), "there is a key already")
	if read(t, key) != made {
		t.Error("a second key took the place of the first")
	}
	public, err := minisign.PublicKeyFromFile(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if want := "# a\nkey=${TOOL_PUBLIC_KEY:-" + public.String() + "}\necho ${TOOL_PUBLIC_KEY:-" + public.String() + "}\n"; read(t, installer) != want {
		t.Errorf("the installer has\n%s", read(t, installer))
	}
	if st, _ := os.Stat(installer); st.Mode().Perm() != 0o755 {
		t.Error("the installer does not run anymore")
	}

	// It is not the key the program checks with, until it is built again.
	err = do(say(password), "sign", "v1.2.3")
	wants(t, err, publicKey+" has another public key")
	if strings.Contains(err.Error(), password) {
		t.Error("the error has the password")
	}
	err = do(say("not the password"), "sign", "v1.2.3")
	wants(t, err, "does not open")
	if strings.Contains(err.Error(), "not the password") || len(g.calls) > 0 {
		t.Errorf("%v, %q", err, g.calls)
	}
	j.Program.Key = read(t, publicKey)
	if err := do(say(password), "sign", "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	if err := j.Program.VerifySums(public, "v1.2.3", []byte(sums), []byte(g.releases["v1.2.3"][release.SignatureFile])); err != nil {
		t.Error(err)
	}
}

func TestSign(t *testing.T) {
	j, g, s, out := shop(t)
	before := ""
	j.Before = func(ctx context.Context, w *Work) error {
		if _, err := w.Published(ctx, "birds", "birds.signed"); !errors.Is(err, release.ErrMissing) {
			t.Errorf("a release there is not: %v", err)
		}
		if _, err := w.Published(ctx, "v1.2.3", "none"); !errors.Is(err, release.ErrMissing) {
			t.Errorf("a file there is not: %v", err)
		}
		b, err := w.Published(ctx, "v1.2.3", release.SumsFile)
		before = w.Version + " " + string(b)
		return err
	}
	if err := j.do(t.Context(), []string{"sign", "v1.2.3"}); err != nil {
		t.Fatal(err)
	}
	if before != "v1.2.3 "+sums {
		t.Errorf("the hook saw %q", before)
	}
	signature := []byte(g.releases["v1.2.3"][release.SignatureFile])
	if err := j.Program.VerifySums(s.public, "v1.2.3", []byte(sums), signature); err != nil {
		t.Error(err)
	}
	if err := j.Program.VerifySums(s.public, "v1.2.4", []byte(sums), signature); err == nil {
		t.Error("the signature of one version was good for another")
	}
	if !strings.Contains(out.String(), "v1.2.3 is signed") {
		t.Error(out)
	}
	// Again, and one that is only a trial.
	for _, v := range []string{"v1.2.3", "v1.2.4-rc.1"} {
		if err := j.do(t.Context(), []string{"sign", v}); err != nil {
			t.Fatal(err)
		}
	}
	const upload, latest = "upload v1.2.3 SHA256SUMS.minisig", "edit v1.2.3 --prerelease=false --latest"
	if want := []string{upload, latest, upload, latest, "upload v1.2.4-rc.1 SHA256SUMS.minisig"}; !slices.Equal(g.calls, want) {
		t.Errorf("%q, want %q", g.calls, want)
	}
}

// Nothing is signed or sent when something is not right.
func TestSignRefuses(t *testing.T) {
	j, g, _, _ := shop(t)
	good := *j
	for _, c := range []struct {
		say, version string
		change       func()
		want         string
	}{
		{"no version", "", func() {}, "like v1.2.3"},
		{"a version without its v", "1.2.3", func() {}, "like v1.2.3"},
		{"not published", "v9.0.0", func() {}, "not published yet"},
		{"no sums", "v1.2.5", func() {}, "has no SHA256SUMS"},
		{"empty sums", "v1.2.6", func() {}, "names no file"},
		{"no tag", "v1.2.7", func() {}, "could not get the tag v1.2.7"},
		{"no network", "v1.2.3", func() { g.broken = "view" }, "no network"},
		{"no way to build", "v1.2.3", func() { j.Build = nil }, "how its versions are built"},
		{"the program refuses", "v1.2.3", func() { j.Before = func(context.Context, *Work) error { return errors.New("birds first") } }, "birds first"},
		{"nothing to prepare with", "v1.2.3", func() { j.Prepare = [][]string{{"sh", "-c", "echo broken; echo why >&2; exit 3"}} }, "broken\nwhy"},
		{"a build that fails", "v1.2.3", func() { j.Build = []string{"false"} }, "exit status 1"},
		{"a build without sums", "v1.2.3", func() { j.Build = []string{"true"} }, "did not leave the sums"},
		{"other files", "v1.2.3", func() {
			j.Output = "other"
			j.Build = []string{"sh", "-c", "mkdir other; echo 'abd  tool_linux_amd64' > other/SHA256SUMS"}
		}, "  GitHub: abc  tool_linux_amd64\n  here:   abd  tool_linux_amd64"},
		{"no key", "v1.2.3", func() { j.open = j.openKey; t.Setenv("TOOL_KEY", "/none") }, "looked for in\n  /none (TOOL_KEY can name another file)"},
	} {
		*j, g.broken = good, ""
		c.change()
		err := j.do(t.Context(), []string{"sign", c.version})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.say, err, c.want)
		}
	}
	if len(g.calls) > 0 {
		t.Errorf("sent %q", g.calls)
	}
	*j, g.broken = good, "edit"
	wants(t, j.do(t.Context(), []string{"sign", "v1.2.3"}), "is signed, but is not the latest")
	if got := difference("a\nb", "b\na"); !strings.Contains(got, "another order") {
		t.Error(got)
	}
}

// Only what is in main is built and signed: a tag has no review of its own.
func TestSignOnlyFromMain(t *testing.T) {
	j, g, _, _ := shop(t)
	git := func(args ...string) string { t.Helper(); return gitIn(t, j.root, args...) }
	first := git("rev-parse", "HEAD")
	reviewed := git("commit-tree", "HEAD^{tree}", "-p", first, "-m", "second")
	alone := git("commit-tree", "HEAD^{tree}", "-p", first, "-m", "nobody saw this")
	git("push", "-q", "origin", reviewed+":refs/heads/main", reviewed+":refs/tags/v1.3.0", alone+":refs/tags/v1.4.0")
	g.releases["v1.3.0"] = map[string]string{release.SumsFile: sums}
	g.releases["v1.4.0"] = map[string]string{release.SumsFile: sums}
	ran := false // the hook comes before all that is built
	j.Before = func(context.Context, *Work) error { ran = true; return nil }
	sign := func(version string) error {
		git("update-ref", "refs/remotes/origin/main", first) // this copy did not see the second commit yet
		ran, g.calls = false, nil
		return j.do(t.Context(), []string{"sign", version})
	}

	for _, v := range []string{"v1.3.0", "v1.2.3"} { // the last commit of main, and one before it
		if err := sign(v); err != nil || !ran {
			t.Errorf("%s is in main: %v", v, err)
		}
	}
	refused := func(err error, wanted string) {
		t.Helper()
		wants(t, err, wanted)
		if ran || len(g.calls) > 0 {
			t.Errorf("it went on: ran %v, sent %q", ran, g.calls)
		}
	}
	const no = "not in main"
	refused(sign("v1.4.0"), no)
	refused(sign("v1.4.0"), "merge it into main by pull request")

	// Git that does not answer is not an answer.
	g.git = "merge-base"
	for _, v := range []string{"v1.3.0", "v1.4.0"} {
		err := sign(v)
		refused(err, "could not find out if it is in main")
		refused(err, "git is broken")
		if strings.Contains(err.Error(), no) {
			t.Errorf("%s: a failure reads as an answer: %v", v, err)
		}
	}
	g.git = ""
	gitIn(t, git("remote", "get-url", "origin"), "update-ref", "-d", "refs/heads/main")
	err := sign("v1.3.0")
	refused(err, "could not get main")
	if strings.Contains(err.Error(), no) {
		t.Errorf("a failure reads as an answer: %v", err)
	}
}

// Ctrl+C in the middle of the build: shop sees that nothing is left behind.
func TestInterrupted(t *testing.T) {
	j, g, _, _ := shop(t)
	ctx, stop := context.WithCancel(t.Context())
	j.Before = func(context.Context, *Work) error { stop(); return nil }
	if err := j.do(ctx, []string{"sign", "v1.2.3"}); !errors.Is(err, context.Canceled) || len(g.calls) > 0 {
		t.Errorf("%v, %q", err, g.calls)
	}
}

func TestList(t *testing.T) {
	j, g, s, out := shop(t)
	good := List{Name: "birds", File: "birds.signed", Title: "Birds", Done: "See them.", Replace: []string{"all.zip"},
		Build: func(ctx context.Context, w *Work) ([]byte, string, error) {
			write(t, w.Out+"/wren-1.zip", "wren")
			b, err := w.Run(ctx, "cat", "birds.txt")
			return []byte(b), "new: " + b, err
		},
		Sign: func(_ context.Context, w *Work, list []byte, key minisign.PrivateKey) ([]byte, error) {
			write(t, w.Out+"/all.zip", "all")
			return minisign.Sign(key, list), nil
		}}
	do := func(change func(l *List)) error {
		l := good
		if change != nil {
			change(&l)
		}
		j.Lists, g.calls = []List{l}, nil
		out.Reset()
		return j.do(t.Context(), []string{"birds"})
	}
	if err := do(nil); err != nil {
		t.Fatal(err)
	}
	if !minisign.Verify(s.public, []byte("wren"), []byte(g.releases["birds"]["birds.signed"])) {
		t.Error("the list is not signed")
	}
	if want := []string{"create birds --prerelease --latest=false", "upload birds wren-1.zip", "upload birds all.zip", "upload birds birds.signed"}; !slices.Equal(g.calls, want) {
		t.Errorf("%q, want %q", g.calls, want)
	}
	if !strings.Contains(out.String(), "new: wren") || !strings.Contains(out.String(), "See them.") {
		t.Error(out)
	}
	// What is there stays as it was.
	if err := do(nil); err != nil || !slices.Equal(g.calls, []string{"upload birds all.zip", "upload birds birds.signed"}) {
		t.Errorf("%v, %q", err, g.calls)
	}

	j.open = func(context.Context) (signer, error) { return signer{}, errors.New("the key was opened") }
	err := do(func(l *List) {
		l.Build = func(context.Context, *Work) ([]byte, string, error) { return nil, "list 4 is there", nil }
	})
	if err != nil || len(g.calls) > 0 || !strings.Contains(out.String(), "list 4 is there\n\nThere is nothing new to sign.") {
		t.Errorf("%v, %q, %s", err, g.calls, out)
	}
	wants(t, do(nil), "the key was opened")
	j.open = func(context.Context) (signer, error) { return s, nil }
	for want, change := range map[string]func(*List){
		"no birds": func(l *List) {
			l.Build = func(context.Context, *Work) ([]byte, string, error) { return nil, "", errors.New("no birds") }
		},
		"is empty": func(l *List) {
			l.Sign = func(context.Context, *Work, []byte, minisign.PrivateKey) ([]byte, error) { return nil, nil }
		},
		"before the others":        func(l *List) { l.File = "all.zip" },
		"never changes: it needs":  func(l *List) { l.Tag = "v1.2.3"; g.releases["v1.2.3"]["wren-1.zip"] = "another" },
		"looked for in\n  /none (": func(*List) { t.Setenv("TOOL_KEY", "/none") },
	} {
		err := do(change)
		wants(t, err, want)
		if len(g.calls) > 0 {
			t.Errorf("%s: sent %q", want, g.calls)
		}
		t.Setenv("TOOL_KEY", j.root+"/birds.txt")
	}
	g.broken = "view"
	wants(t, do(nil), "no network")
}

func TestFetch(t *testing.T) {
	j, g, s, _ := shop(t)
	_, other, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const good = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  tool_linux_amd64\n" // of abc
	sign := func(key minisign.PrivateKey, text, as string) map[string]string {
		return map[string]string{release.SumsFile: text, release.SignatureFile: string(minisign.SignWithComments(key, []byte(text), as, "")),
			"tool_linux_amd64": "abc", "NOTICES": "not signed"}
	}
	dir := filepath.Join(t.TempDir(), "signed")
	fetch := func(files map[string]string) error {
		g.releases["v1.2.3"] = files
		return j.do(t.Context(), []string{"fetch", "v1.2.3", dir})
	}
	with := func(files map[string]string, name, text string) map[string]string {
		if files[name] = text; text == "" {
			delete(files, name)
		}
		return files
	}
	for _, c := range []struct {
		say   string
		files map[string]string
		want  string
	}{
		{"no signature", with(sign(s.private, good, "tool v1.2.3"), release.SignatureFile, ""), "not signed"},
		{"another key", sign(other, good, "tool v1.2.3"), "not from tool's key"},
		{"another version", sign(s.private, good, "tool v1.2.2"), "another release"},
		{"another program", sign(s.private, good, "fork v1.2.3"), "another release"},
		{"other sums", with(sign(s.private, good, "tool v1.2.3"), release.SumsFile, good+good), "not from tool's key"},
		{"another file", with(sign(s.private, good, "tool v1.2.3"), "tool_linux_amd64", "abd"), "not the file that was signed"},
		{"no files", sign(s.private, "", "tool v1.2.3"), "names no file"},
		{"a file outside", sign(s.private, strings.Replace(good, "tool_", "../", 1), "tool v1.2.3"), "not the name of a file"},
	} {
		if err := fetch(c.files); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.say, err, c.want)
		}
		if left, _ := os.ReadDir(dir); len(left) > 0 {
			t.Errorf("%s: left %v", c.say, left)
		}
	}
	if err := fetch(sign(s.private, good, "tool v1.2.3")); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dir + "/tool_linux_amd64"); err != nil || st.Mode().Perm() != 0o755 || !missing(dir+"/NOTICES") {
		t.Errorf("%v %v", st, err)
	}
	wants(t, fetch(nil), "is not empty")
	wants(t, j.do(t.Context(), []string{"fetch", "v8", dir}), "like v1.2.3")
	j.Program.Key = ""
	wants(t, j.do(t.Context(), []string{"fetch", "v1.2.3", dir}), "public key")
}

// All the places that have the key are looked at, before a password is asked for.
func TestPlacesOfTheKey(t *testing.T) {
	j, _, s, _ := shop(t)
	write(t, installer, "KEY="+s.public.String()+";")
	place := Place{File: installer, Pattern: `KEY=([^;]+);`}
	j.AlsoIn = []Place{place}
	if err := j.trusts(s.public); err != nil {
		t.Error(err)
	}
	write(t, installer, "KEY=another;")
	wants(t, j.trusts(s.public), installer+" has another public key")

	t.Setenv("TOOL_KEY", filepath.Join(j.root, "new.key"))
	for want, p := range map[string]Place{
		"missing closing":     {installer, "("},
		"needs one group":     {installer, "KEY"},
		"found no public key": {installer, "NONE=(.)"},
		"without a key":       {installer, "KEY(x)?"},
		"no such file":        {"none", "(.)"},
	} {
		j.AlsoIn = []Place{p}
		wants(t, j.do(t.Context(), []string{"new-key"}), want)
	}
	j.AlsoIn = nil
	for want, ask := range map[string]asker{
		"asked for":    nobody,
		"too short":    say("short"),
		"not the same": say(password, "another long one"),
		"answers ran away": func() asker {
			n := 0
			return func(context.Context, string) (string, error) {
				n++
				return password, []error{nil, errors.New("answers ran away")}[n-1]
			}
		}(),
	} {
		j.ask = ask
		wants(t, j.do(t.Context(), []string{"new-key"}), want)
	}
	if !missing("new.key") {
		t.Error("a key was made without its password")
	}
	write(t, "new.key", "here")
	wants(t, writeNew("new.key", nil), "there is a key already")
	j.Program.Key = "unreadable"
	wants(t, j.trusts(s.public), publicKey)
}

func TestUse(t *testing.T) {
	j, _, _, _ := shop(t)
	j.Lists = []List{{Name: "birds"}}
	for _, args := range [][]string{nil, {"fish"}, {"sign"}, {"new-key", "x"}, {"fetch", "v1.2.3"}} {
		wants(t, j.do(t.Context(), args), "fetch VERSION DIRECTORY\n  birds")
	}
	t.Chdir(t.TempDir())
	wants(t, j.do(t.Context(), []string{"new-key"}), "inside the repository of tool")
	t.Setenv("TOOL_KEY", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	if _, err := j.hasKey(); err == nil {
		t.Error("no home folder")
	}
}

func TestGoVersion(t *testing.T) {
	for text, want := range map[string]string{"module a\n\ngo 1.27.4\n": "1.27.4", "go 1.27.0\n\ntoolchain go1.27.5\n": "1.27.5", "module go\n": ""} {
		if got := goVersion([]byte(text)); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

func TestSteps(t *testing.T) {
	var out bytes.Buffer
	s := &screen{out: &out, moves: true, width: func() int { return 12 }}
	t.Setenv("NO_COLOR", "1")
	if err := s.step("Doing something long", "Done", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	s.moving(1, "Doing something long", 0)
	if got := out.String(); !strings.HasSuffix(got, "\r\x1b[K✓ Done\n\r\x1b[K⠙ Doing som") {
		t.Errorf("%q", got)
	}
	out.Reset()
	bad := errors.New("no")
	if err := s.step("Doing", "Done", func() error { return bad }); err != bad || !strings.HasSuffix(out.String(), "✗ Doing\n") {
		t.Errorf("%v, %q", err, &out)
	}
	t.Setenv("NO_COLOR", "")
	if got := paint(green, "a"); got != "\x1b[32ma\x1b[0m" {
		t.Errorf("%q", got)
	}
	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if s := newScreen(f); s.moves || s.width() != 80 {
		t.Error("a file is not a terminal")
	}
}
