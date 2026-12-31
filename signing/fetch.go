package signing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/capikit/release"
)

// fetch leaves in dir the files that the sums of a version name, when the key of
// the program signed them for this version. Until all are checked, none is there.
func (j *job) fetch(ctx context.Context, version, dir string) error {
	key, err := j.Program.PublicKey("")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if there, err := os.ReadDir(dir); err != nil {
		return err
	} else if len(there) > 0 {
		return fmt.Errorf("%s is not empty: what is in it could be taken for a signed file", dir)
	}
	temp, err := os.MkdirTemp(dir, ".fetch-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	return j.screen.step("Getting the signed files of "+version, "The files of "+version+" are signed", func() error {
		names, err := j.assets(ctx, version)
		if err != nil {
			return err
		}
		for _, name := range []string{release.SumsFile, release.SignatureFile} {
			if !slices.Contains(names, name) {
				return fmt.Errorf("the release %s has no %s: it is not signed", version, name)
			}
		}
		text, err := j.download(ctx, version, release.SumsFile)
		if err != nil {
			return err
		}
		signature, err := j.download(ctx, version, release.SignatureFile)
		if err != nil {
			return err
		}
		if err := j.Program.VerifySums(key, version, text, signature); err != nil {
			return err
		}
		sums := release.ReadSums(text)
		if len(sums) == 0 {
			return errors.New(release.SumsFile + " names no file")
		}
		for name, want := range sums {
			if name != filepath.Base(name) || !filepath.IsLocal(name) || name == "." {
				return fmt.Errorf("%q is not the name of a file", name)
			}
			b, err := j.download(ctx, version, name)
			if err != nil {
				return err
			}
			if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != want {
				return fmt.Errorf("%s is not the file that was signed", name)
			}
			if err := os.WriteFile(filepath.Join(temp, name), b, 0o755); err != nil {
				return err
			}
		}
		for name := range sums {
			if err := os.Rename(filepath.Join(temp, name), filepath.Join(dir, name)); err != nil {
				return err
			}
		}
		return nil
	})
}
