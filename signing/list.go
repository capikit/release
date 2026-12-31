package signing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/capikit/release"
)

// list makes, signs and publishes a list, from what is in main.
func (j *job) list(ctx context.Context, l List) error {
	if l.Tag == "" {
		l.Tag = l.Name
	}
	// The password is asked for after the list is made: who signs sees before what
	// changes, and has nothing to type when nothing did.
	if _, err := j.hasKey(); err != nil {
		return err
	}
	var w *Work
	var list []byte
	var said string
	err := j.screen.step("Making the list of "+l.Name+" of main", "Made the list of "+l.Name+" of main", func() error {
		const main = "refs/remotes/origin/main"
		_, err := j.git(ctx, "fetch", "-q", "origin", "+refs/heads/main:"+main)
		if err == nil {
			w, err = j.copyOf(ctx, main)
		}
		if err == nil {
			list, said, err = l.Build(ctx, w)
		}
		return err
	})
	if w != nil {
		defer w.remove()
	}
	if err != nil {
		return err
	}
	if said != "" {
		j.screen.say("\n" + strings.TrimSpace(said) + "\n")
	}
	if list == nil {
		j.screen.say("There is nothing new to sign.")
		return nil
	}

	s, err := j.open(ctx)
	if err != nil {
		return err
	}
	var signed []byte
	err = j.screen.step("Signing the list", "The list is signed", func() (err error) {
		signed, err = l.Sign(ctx, w, list, s.private)
		if err == nil && len(signed) == 0 {
			err = errors.New("the signed list is empty")
		}
		return err
	})
	if err != nil {
		return err
	}
	err = j.screen.step("Sending the list", "The list is published", func() error { return j.sendList(ctx, w, l, signed) })
	if err != nil {
		return err
	}
	if l.Done != "" {
		j.screen.say("\n" + l.Done)
	}
	return nil
}

// sendList publishes what goes with a list, and only then the list: it never
// names what is not there.
func (j *job) sendList(ctx context.Context, w *Work, l List, signed []byte) error {
	files, err := os.ReadDir(w.Out)
	if err != nil {
		return err
	}
	have, err := j.assets(ctx, l.Tag)
	if errors.Is(err, release.ErrMissing) {
		var commit string
		if commit, err = j.sys.run(ctx, w.Dir, os.Environ(), "git", "rev-parse", "HEAD"); err != nil {
			return err
		}
		_, err = j.gh(ctx, "create", l.Tag, "--prerelease", "--latest=false", "--target", strings.TrimSpace(commit), "--title", l.Title, "--notes", l.Notes)
	}
	if err != nil {
		return err
	}
	var once, again []string
	for _, f := range files {
		path := filepath.Join(w.Out, f.Name())
		switch {
		case f.Name() == l.File:
			return fmt.Errorf("%s is the list: it cannot go before the others", l.File)
		case slices.Contains(l.Replace, f.Name()):
			again = append(again, path)
		case !slices.Contains(have, f.Name()):
			once = append(once, path)
		default:
			if err := j.unchanged(ctx, l.Tag, path); err != nil {
				return err
			}
		}
	}
	if len(once) > 0 { // without --clobber: it fails when it is there
		if _, err := j.gh(ctx, append([]string{"upload", l.Tag}, once...)...); err != nil {
			return err
		}
	}
	list := filepath.Join(w.temp, l.File)
	if err := os.WriteFile(list, signed, 0o644); err != nil {
		return err
	}
	for _, path := range append(again, list) {
		if _, err := j.gh(ctx, "upload", l.Tag, path, "--clobber"); err != nil {
			return err
		}
	}
	return nil
}

// unchanged refuses a file that was published before with another content.
func (j *job) unchanged(ctx context.Context, tag, path string) error {
	here, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	there, err := j.download(ctx, tag, filepath.Base(path))
	if err == nil && !bytes.Equal(here, there) {
		err = fmt.Errorf("%s was published before with another content, and a published file never changes: it needs a new version", filepath.Base(path))
	}
	return err
}
