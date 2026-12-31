package signing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/capikit/release"
)

// runner runs the other programs, such as git and gh. Tests have their own.
type runner interface {
	// run gives what the program printed. env is all of its environment.
	run(ctx context.Context, dir string, env []string, args ...string) (string, error)
}

type system struct{}

func (system) run(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir, cmd.Env = dir, env
	var out, wrong bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &wrong
	// make tells its own children to end too.
	cmd.Cancel = func() error {
		if cmd.Process.Signal(syscall.SIGTERM) != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 10 * time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil // it ended well, and left something of its own running
	}
	if err != nil {
		said := strings.TrimSpace(last(out.String(), 20) + "\n" + last(wrong.String(), 20))
		return "", fmt.Errorf("%s: %w\n%s", strings.Join(args[:min(len(args), 3)], " "), err, said)
	}
	return out.String(), nil
}

// last is the end of a long text.
func last(text string, lines int) string {
	all := strings.Split(strings.TrimSpace(text), "\n")
	return strings.Join(all[max(0, len(all)-lines):], "\n")
}

// Work is a clean copy of the source, in a temporary folder, and what goes with it.
type Work struct {
	Dir     string // the copy
	Out     string // an empty folder, for the files that go with a list
	Version string // what is going to be signed; empty for a list
	job     *job
	temp    string
}

// copyOf makes a clean copy of a commit. Whoever asks calls remove.
func (j *job) copyOf(ctx context.Context, commit string) (*Work, error) {
	temp, err := os.MkdirTemp("", j.Program.Name+"-release-")
	if err != nil {
		return nil, err
	}
	w := &Work{Dir: filepath.Join(temp, "src"), Out: filepath.Join(temp, "out"), job: j, temp: temp}
	if err = os.Mkdir(w.Out, 0o755); err == nil {
		_, err = j.git(ctx, "worktree", "add", "-q", "--detach", w.Dir, commit)
	}
	if err != nil {
		w.remove()
		return nil, err
	}
	return w, nil
}

// remove takes the copy away, also after Ctrl+C.
func (w *Work) remove() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// Twice: also the one that Ctrl+C left half made. When there is none, it fails.
	_, _ = w.job.git(ctx, "worktree", "remove", "--force", "--force", w.Dir)
	if err := os.RemoveAll(w.temp); err != nil {
		w.job.screen.say("A temporary folder was left behind: " + err.Error())
	}
}

// Run runs a command in the copy, with the Go that its go.mod asks for, and gives
// what it printed.
func (w *Work) Run(ctx context.Context, args ...string) (string, error) {
	// What was asked of the make that called this is not for the one it calls.
	env := slices.DeleteFunc(os.Environ(), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return slices.Contains([]string{"MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "MAKELEVEL", "GOTOOLCHAIN"}, name)
	})
	gomod, err := os.ReadFile(filepath.Join(w.Dir, "go.mod"))
	if err != nil {
		return "", err
	}
	version := goVersion(gomod)
	if version == "" {
		return "", errors.New("go.mod does not say the version of Go")
	}
	return w.job.sys.run(ctx, w.Dir, append(env, "GOTOOLCHAIN=go"+version), args...)
}

var goLine = regexp.MustCompile(`(?m)^(?:toolchain go|go )(\S+)`)

// goVersion is what go.mod builds with: its line toolchain, or else the line go.
func goVersion(gomod []byte) string {
	version := ""
	for _, m := range goLine.FindAllSubmatch(gomod, -1) {
		version = string(m[1]) // toolchain comes after go
	}
	return version
}

// Published brings a file that a release of the program has. The error is
// release.ErrMissing when there is no such release or file. Nothing is checked:
// whoever asks checks what comes.
func (w *Work) Published(ctx context.Context, tag, name string) ([]byte, error) {
	names, err := w.job.assets(ctx, tag)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(names, name) {
		return nil, fmt.Errorf("%s of the release %s: %w", name, tag, release.ErrMissing)
	}
	return w.job.download(ctx, tag, name)
}

func (j *job) git(ctx context.Context, args ...string) (string, error) {
	return j.sys.run(ctx, j.root, os.Environ(), append([]string{"git"}, args...)...)
}

// main is the branch main of GitHub, as fetchMain left it here.
const main = "refs/remotes/origin/main"

func (j *job) fetchMain(ctx context.Context) error {
	_, err := j.git(ctx, "fetch", "-q", "origin", "+refs/heads/main:"+main)
	return err
}

// inMain refuses a tag whose commit is not in the history of main. The branch
// is protected by review and a tag is not: whoever can push could put one on a
// commit that nobody saw, and what is built from it runs here, beside the key.
func (j *job) inMain(ctx context.Context, tag, version string) error {
	if err := j.fetchMain(ctx); err != nil {
		return fmt.Errorf("%s was not signed: could not get main, to see if the version is in it: %w", version, err)
	}
	_, err := j.git(ctx, "merge-base", "--is-ancestor", tag, main)
	// Git says no with 1. With anything else it did not find out.
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return fmt.Errorf("%s was not signed: its tag is on a commit that is not in main, where changes are reviewed. See who made the tag and why. To publish that change, merge it into main by pull request and make a new version from there", version)
	}
	if err != nil {
		return fmt.Errorf("%s was not signed: could not find out if it is in main: %w", version, err)
	}
	return nil
}

// gh runs a command of the releases of the program.
func (j *job) gh(ctx context.Context, args ...string) (string, error) {
	args = append(append([]string{"gh", "release"}, args...), "--repo", j.Program.Repository)
	return j.sys.run(ctx, j.root, append(os.Environ(), "GH_PROMPT_DISABLED=1"), args...)
}

// assets has the names of the files of a release.
func (j *job) assets(ctx context.Context, tag string) ([]string, error) {
	names, err := j.gh(ctx, "view", tag, "--json", "assets", "--jq", ".assets[].name")
	if err != nil {
		if strings.Contains(err.Error(), "release not found") {
			return nil, fmt.Errorf("%s has no release %s: %w", j.Program.Repository, tag, release.ErrMissing)
		}
		return nil, err
	}
	return strings.Fields(names), nil
}

func (j *job) download(ctx context.Context, tag, name string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "release-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if _, err := j.gh(ctx, "download", tag, "--pattern", name, "--dir", dir); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, name))
}
