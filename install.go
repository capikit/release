package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// The steps of Install, in order.
const (
	StepChecksums = "checksums" // reading the release's SHA256SUMS
	StepDownload  = "download"  // Done of Total bytes (Total 0: unknown), many times
	StepVerify    = "verify"    // comparing the SHA-256
	StepTry       = "try"       // running the downloaded binary
	StepReplace   = "replace"   // keeping the old binary and putting the new one in place
)

// Step is one piece of news from Install.
type Step struct {
	Name        string
	File        string // download: the release file
	Done, Total int64  // download
}

func (c *Client) say(s Step) {
	if c.Progress != nil {
		c.Progress(s)
	}
}

// count tells Progress the bytes of file that pass.
func (c *Client) count(file string) func(io.Reader, int64) io.Reader {
	return func(r io.Reader, total int64) io.Reader {
		s := Step{Name: StepDownload, File: file, Total: max(total, 0)}
		c.say(s)
		return io.TeeReader(r, writer(func(n int) { s.Done += int64(n); c.say(s) }))
	}
}

type writer func(n int)

func (w writer) Write(b []byte) (int, error) { w(len(b)); return len(b), nil }

// Sum is what the binary of a release for this platform has to be, by its
// SHA-256. Only Check makes one.
type Sum struct{ version, file, hex string }

// ReadSums is the SHA-256 of each file that a SHA256SUMS names. It does not say
// who made them: VerifySums does.
func ReadSums(text []byte) map[string]string {
	sums := map[string]string{}
	for line := range strings.Lines(string(text)) {
		if f := strings.Fields(line); len(f) == 2 {
			sums[strings.TrimPrefix(f[1], "*")] = strings.ToLower(f[0])
		}
	}
	return sums
}

// Check reads the sums of a release, and refuses them when they are not signed
// for this program and version.
func (c *Client) Check(ctx context.Context, version string) (Sum, error) {
	if !Valid(version) {
		return Sum{}, fmt.Errorf("%q is not a release version", version)
	}
	k, err := c.key()
	if err != nil {
		return Sum{}, err
	}
	c.say(Step{Name: StepChecksums})
	sums, err := c.File(ctx, version, SumsFile, 1<<20)
	if err != nil {
		return Sum{}, err
	}
	if k != nil {
		signature, err := c.File(ctx, version, SignatureFile, 1<<14)
		if err != nil {
			return Sum{}, fmt.Errorf("release %s is not signed, so it is not installed (%w)", version, err)
		}
		if err := c.Program.VerifySums(*k, version, sums, signature); err != nil {
			return Sum{}, err
		}
	}
	want := Sum{version: version, file: c.Program.Asset(runtime.GOOS, runtime.GOARCH)}
	want.hex = ReadSums(sums)[want.file]
	if len(want.hex) != 64 {
		return Sum{}, fmt.Errorf("release %s has no %s", version, want.file)
	}
	return want, nil
}

// Fetch brings the binary that want is of to a file beside target, already
// compared with its sum, to take its place. through sees what comes, and may be
// nil. Whoever asks removes the file.
func (c *Client) Fetch(ctx context.Context, want Sum, target string, through func(io.Reader, int64) io.Reader) (path string, err error) {
	if want.hex == "" {
		return "", errors.New("the sums of the release were not checked")
	}
	if through == nil {
		through = c.count(want.file)
	}
	// The file comes first, so that nothing is downloaded in vain.
	tmp, err := os.CreateTemp(filepath.Dir(target), "."+c.Program.Name+"-update-*")
	if err != nil {
		return "", err
	}
	defer func() {
		tmp.Close()
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()
	h := sha256.New()
	if err := c.get(ctx, want.version, want.file, io.MultiWriter(tmp, h), 1<<30, through); err != nil {
		return "", err
	}
	c.say(Step{Name: StepVerify})
	if got := hex.EncodeToString(h.Sum(nil)); got != want.hex {
		return "", fmt.Errorf("%s: checksum mismatch (got %s, want %s)", want.file, got, want.hex)
	}
	if err := tmp.Chmod(0o755); err != nil {
		return "", err
	}
	// On the disk before it takes the place of another.
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return tmp.Name(), nil
}

// Try runs a downloaded binary, to know that it works here and that it is the
// version it should be.
func Try(ctx context.Context, path, version string) error {
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return fmt.Errorf("the downloaded binary does not run: %w", err)
	}
	want := strings.TrimPrefix(version, "v")
	if !slices.ContainsFunc(strings.Fields(string(out)), func(w string) bool { return strings.TrimPrefix(w, "v") == want }) {
		return fmt.Errorf("the downloaded binary reports %q, not %s", strings.TrimSpace(string(out)), version)
	}
	return nil
}

// Install downloads version for this platform, checks it against the signed
// sums of the release and that it runs, and atomically replaces target.
func (c *Client) Install(ctx context.Context, version, target string) error {
	want, err := c.Check(ctx, version)
	if err != nil {
		return err
	}
	path, err := c.Fetch(ctx, want, target, nil)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	c.say(Step{Name: StepTry})
	if err := Try(ctx, path, version); err != nil {
		return err
	}
	c.say(Step{Name: StepReplace})
	return Replace(path, target)
}

// previous is where the replaced binary is kept until the next update.
func previous(target string) string { return target + ".previous" }

// Replace puts the binary at path in the place of target. What it replaces is
// kept, so that a release that does not come up can be undone.
func Replace(path, target string) error {
	if err := keepPrevious(target); err != nil {
		return fmt.Errorf("keep the installed binary: %w", err)
	}
	return os.Rename(path, target)
}

// keepPrevious copies the running binary aside before it is replaced.
func keepPrevious(target string) error {
	src, err := os.Open(target)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+"-previous-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), previous(target))
}

// Rollback puts back the binary the last Install replaced.
func Rollback(target string) error {
	if _, err := os.Stat(previous(target)); err != nil {
		return errors.New("the previous binary was not kept")
	}
	return os.Rename(previous(target), target)
}
