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
	"sync"

	"aead.dev/minisign"

	"github.com/capikit/release"
)

// sign signs a version that is published, after building the same files here.
func (j *job) sign(ctx context.Context, version string) error {
	if len(j.Build) == 0 {
		return errors.New("the program does not say how its versions are built")
	}
	// The key comes first: what follows takes a while, and nobody has to wait for it.
	s, err := j.open(ctx)
	if err != nil {
		return err
	}
	var w *Work
	var published []byte
	err = j.screen.step("Getting "+version, "Got the source of "+version+" and the sums that GitHub has", func() error {
		names, err := j.assets(ctx, version)
		if errors.Is(err, release.ErrMissing) {
			return fmt.Errorf("%s is not published yet: see if the workflow that publishes it has ended (%w)", version, err)
		}
		if err != nil {
			return err
		}
		if !slices.Contains(names, release.SumsFile) {
			return fmt.Errorf("the release %s has no %s: see if the workflow that publishes it has ended", version, release.SumsFile)
		}
		if published, err = j.download(ctx, version, release.SumsFile); err != nil {
			return err
		}
		if len(release.ReadSums(published)) == 0 {
			return fmt.Errorf("%s of %s names no file", release.SumsFile, version)
		}
		tag := "refs/tags/" + version
		if _, err := j.git(ctx, "fetch", "-q", "--no-tags", "origin", tag+":"+tag); err != nil {
			return fmt.Errorf("could not get the tag %s. If it is not the same here and in GitHub, find out why before signing: %w", version, err)
		}
		if err := j.inMain(ctx, tag, version); err != nil {
			return err
		}
		w, err = j.copyOf(ctx, tag)
		return err
	})
	if w != nil {
		defer w.remove()
	}
	if err != nil {
		return err
	}
	w.Version = version
	if j.Before != nil {
		err := j.screen.step("Checking what has to be published before", "What has to be published before is there", func() error { return j.Before(ctx, w) })
		if err != nil {
			return fmt.Errorf("%s was not signed: %w", version, err)
		}
	}
	err = j.screen.step("Building "+version+" here, to compare it with what GitHub published",
		"The files of GitHub are the same that this source builds", func() error { return j.same(ctx, w, published) })
	if err != nil {
		return fmt.Errorf("%s was not signed: %w", version, err)
	}

	signature := minisign.SignWithComments(s.private, published, j.Program.SignedAs(version), "signature of "+j.Program.SignedAs(version))
	if err := j.Program.VerifySums(s.public, version, published, signature); err != nil {
		return err
	}
	file := filepath.Join(w.temp, release.SignatureFile)
	if err := os.WriteFile(file, signature, 0o644); err != nil {
		return err
	}
	err = j.screen.step("Sending the signature", "The signature is there", func() error {
		_, err := j.gh(ctx, "upload", version, file, "--clobber")
		return err
	})
	if err != nil {
		return err
	}
	if !strings.Contains(version, "-") {
		err := j.screen.step("Making it the latest version", "It is the latest version", func() error {
			_, err := j.gh(ctx, "edit", version, "--prerelease=false", "--latest")
			return err
		})
		if err != nil {
			return fmt.Errorf("%s is signed, but is not the latest version yet. Run this again: %w", version, err)
		}
	}
	j.screen.say(fmt.Sprintf("\n%s is signed: it can be installed now.\nhttps://github.com/%s/releases/tag/%s", version, j.Program.Repository, version))
	return nil
}

// same builds the version, and refuses it when it is not what was published.
func (j *job) same(ctx context.Context, w *Work, published []byte) error {
	if err := w.together(ctx, j.Prepare); err != nil {
		return err
	}
	if err := w.together(ctx, [][]string{j.Build}); err != nil {
		return err
	}
	output := j.Output
	if output == "" {
		output = "dist/release"
	}
	here, err := os.ReadFile(filepath.Join(w.Dir, output, release.SumsFile))
	if err != nil {
		return fmt.Errorf("the build did not leave the sums of its files: %w", err)
	}
	if !bytes.Equal(here, published) {
		return errors.New("the published files are not the ones that this source builds\n" + difference(string(published), string(here)))
	}
	return nil
}

// together runs commands of the program at the same time. The first that fails
// ends the others.
func (w *Work) together(ctx context.Context, commands [][]string) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var all sync.WaitGroup
	for _, c := range commands {
		args := make([]string, len(c))
		for i, word := range c {
			args[i] = strings.ReplaceAll(word, "$VERSION", w.Version)
		}
		all.Go(func() {
			if _, err := w.Run(ctx, args...); err != nil {
				cancel(err)
			}
		})
	}
	all.Wait()
	return context.Cause(ctx)
}

// difference has the lines that are only on one side.
func difference(published, here string) string {
	a, b := strings.Split(strings.TrimSpace(published), "\n"), strings.Split(strings.TrimSpace(here), "\n")
	var out []string
	for _, line := range a {
		if !slices.Contains(b, line) {
			out = append(out, "  GitHub: "+line)
		}
	}
	for _, line := range b {
		if !slices.Contains(a, line) {
			out = append(out, "  here:   "+line)
		}
	}
	if out == nil {
		return "  the same lines, in another order or with other spaces"
	}
	return strings.Join(out, "\n")
}
