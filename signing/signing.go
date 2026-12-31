// Package signing is the command that signs and publishes what a program gives
// on GitHub: its releases, and the lists it has besides them.
//
// It runs on the machine of who owns the releases. The private key is encrypted
// with a password and never goes to GitHub. A repository has a small main with a
// Tool, which is
//
//	new-key                  # once: makes the key
//	sign VERSION             # builds a published version again, compares, signs and publishes the signature
//	fetch VERSION DIRECTORY  # brings the binaries of a signed version, for an image
//	LIST                     # makes, signs and publishes one of the lists of the program
//
// Sign refuses a version whose tag is not in the history of main, before it
// builds anything. It needs git and gh, the command of GitHub. Fetch needs only gh.
package signing

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"aead.dev/minisign"

	"github.com/capikit/release"
)

// Tool is what a repository signs, and with which key.
type Tool struct {
	Program release.Program
	// PublicKey is the file, in the repository, that Program.Key comes from:
	// where the public half of a new key goes. AlsoIn has the other places.
	PublicKey string
	AlsoIn    []Place
	// KeyFile is where the private key is, inside the user's folder of settings.
	// Variable is the one of the environment that names another file.
	KeyFile, Variable string
	// Password, when set, is the variable of the environment that has the
	// password, for who signs without a terminal. No other command sees it.
	Password string

	// Build makes the files of a version, in a clean copy of its source. In its
	// words, $VERSION is the version: {"make", "release", "VERSION=$VERSION"}.
	Build []string
	// Prepare has the commands that Build needs before it. They run at the same
	// time.
	Prepare [][]string
	// Output is the folder where Build leaves SHA256SUMS: dist/release when empty.
	Output string
	// Before, when set, can refuse a version before it is built and signed, for
	// example because something else has to be published first.
	Before func(ctx context.Context, w *Work) error

	Lists []List
}

// Place is where a file has the public key in the middle of other text.
type Place struct {
	File    string
	Pattern string // a regular expression, with the key in its only group
}

// List is what the key signs besides releases. It is a file of a release with a
// fixed tag, which is always a pre-release: nobody takes it for a version.
type List struct {
	Name string // the word of the command
	Tag  string // of its release: Name when empty
	File string // the signed list, in that release
	// Title and Notes are for the release, when it has to be made.
	Title, Notes string
	// Done, when set, is what to say at the end.
	Done string
	// Build makes the list from the clean copy of main in w.Dir. What it leaves in
	// w.Out is published before the list, which may name it. said tells what
	// changes, and is shown before the password is asked for. With no list there
	// is nothing new, and said tells why.
	Build func(ctx context.Context, w *Work) (list []byte, said string, err error)
	// Sign gives the list as it is published. It can leave more files in w.Out.
	Sign func(ctx context.Context, w *Work, list []byte, key minisign.PrivateKey) (signed []byte, err error)
	// Replace names the files of w.Out that take the place of the ones published
	// before. Any other is published once, and never changes.
	Replace []string
}

// Main runs the command with the arguments of the program.
func (t Tool) Main() {
	ask := askTerminal
	if password := os.Getenv(t.Password); password != "" {
		// Nothing that is run from here on needs it.
		if err := os.Unsetenv(t.Password); err != nil {
			fmt.Fprintln(os.Stderr, "could not take the password out of the environment:", err)
			os.Exit(1)
		}
		ask = func(context.Context, string) (string, error) { return password, nil }
	}
	// Ctrl+C ends the work, and what is temporary is taken away.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	err := newJob(t, system{}, ask, newScreen(os.Stdout)).do(ctx, os.Args[1:])
	switch {
	case err == nil:
	case ctx.Err() != nil:
		fmt.Fprintln(os.Stderr, "\nStopped.")
		os.Exit(130)
	default:
		fmt.Fprintln(os.Stderr, "\n"+err.Error())
		os.Exit(1)
	}
}

// job is one run of the command.
type job struct {
	Tool
	sys    runner
	ask    asker
	screen *screen
	open   func(context.Context) (signer, error) // openKey, which the tests replace: it is slow on purpose
	root   string                                // of the repository
}

func newJob(t Tool, sys runner, ask asker, s *screen) *job {
	j := &job{Tool: t, sys: sys, ask: ask, screen: s}
	j.open = j.openKey
	return j
}

func (j *job) do(ctx context.Context, args []string) error {
	var work func() error
	switch {
	case len(args) == 1 && args[0] == "new-key":
		work = func() error { return j.newKey(ctx) }
	case len(args) == 2 && args[0] == "sign":
		if err := validVersion(args[1]); err != nil {
			return err
		}
		work = func() error { return j.sign(ctx, args[1]) }
	case len(args) == 3 && args[0] == "fetch":
		if err := validVersion(args[1]); err != nil {
			return err
		}
		return j.fetch(ctx, args[1], args[2])
	case len(args) == 1:
		for _, l := range j.Lists {
			if l.Name == args[0] {
				work = func() error { return j.list(ctx, l) }
			}
		}
	}
	if work == nil {
		use := "use one of:\n  new-key\n  sign VERSION\n  fetch VERSION DIRECTORY"
		for _, l := range j.Lists {
			use += "\n  " + l.Name
		}
		return errors.New(use)
	}
	root, err := j.sys.run(ctx, "", os.Environ(), "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return fmt.Errorf("this has to run inside the repository of %s: %w", j.Program.Name, err)
	}
	j.root = strings.TrimSpace(root)
	return work()
}

// validVersion takes only what can be a tag of a release.
func validVersion(v string) error {
	if !release.Valid(v) || v != strings.TrimSpace(v) || !strings.HasPrefix(v, "v") {
		return fmt.Errorf("%q is not a release version: it has to be like v1.2.3", v)
	}
	return nil
}
