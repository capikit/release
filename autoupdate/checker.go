// Package autoupdate is how a program that runs as a service brings itself to
// another release: it looks for one, asks for it, installs it, sees that it
// comes up, and does that by itself at a certain time when an administrator
// chose so.
//
// The service runs as an unprivileged user that cannot replace its own binary,
// so it only asks for an update: Checker writes the version to a request file,
// and a root systemd unit runs the command of the program that calls
// ApplyRequest. That only accepts a release newer than the installed one.
package autoupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/capikit/release"
)

// Checker caches the latest release for the web app.
type Checker struct {
	Client  *release.Client
	Current string
	// RequestFile, when set, is where the app asks the root updater for a
	// version (see the package comment).
	RequestFile string
	Every       time.Duration

	mu      sync.Mutex
	latest  *release.Release
	checked time.Time
	err     error

	releases releaseCache
}

// Status is what the app shows about updates.
type Status struct {
	Current   string           `json:"current"`
	Latest    *release.Release `json:"latest,omitempty"`
	Available bool             `json:"available"`
	CanApply  bool             `json:"canApply"`
	CheckedAt *time.Time       `json:"checkedAt,omitempty"`
	Error     string           `json:"error,omitempty"`
	Pending   string           `json:"pending,omitempty"` // version asked for, not yet installed
	Last      *Result          `json:"last,omitempty"`    // how the last update ended
}

// Status returns the cached state, checking again when it is older than Every
// or when force is set.
func (k *Checker) Status(ctx context.Context, force bool) Status {
	k.mu.Lock()
	stale := force || k.checked.IsZero() || time.Since(k.checked) > k.every()
	k.mu.Unlock()
	if stale {
		k.Refresh(ctx)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	s := Status{Current: k.Current, Latest: k.latest, CanApply: k.RequestFile != ""}
	if !k.checked.IsZero() {
		t := k.checked
		s.CheckedAt = &t
	}
	if k.err != nil {
		s.Error = k.err.Error()
	}
	if k.latest != nil {
		s.Available = release.Valid(k.Current) && release.Compare(k.latest.Version, k.Current) > 0
	}
	if k.RequestFile != "" {
		if b, err := os.ReadFile(k.RequestFile); err == nil {
			s.Pending = strings.TrimSpace(string(b))
		}
		s.Last = readResult(k.RequestFile)
	}
	return s
}

func (k *Checker) every() time.Duration {
	if k.Every > 0 {
		return k.Every
	}
	return 12 * time.Hour
}

// Refresh looks up the latest release now.
func (k *Checker) Refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r, err := k.Client.Latest(ctx)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.checked = time.Now()
	k.err = err
	if err == nil {
		k.latest = &r
	}
}

// releaseCache keeps the list of releases for a few minutes, so that people
// asking for it do not spend the server's allowance of GitHub requests.
type releaseCache struct {
	mu   sync.Mutex
	list []release.Release
	at   time.Time
}

// Releases lists the releases this server could install, newest first,
// looked up again at most every five minutes (or now, with force).
func (k *Checker) Releases(ctx context.Context, force bool) ([]release.Release, error) {
	cache := &k.releases
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if !force && cache.list != nil && time.Since(cache.at) < 5*time.Minute {
		return cache.list, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	list, err := k.Client.Releases(ctx)
	if err != nil {
		return nil, err
	}
	cache.list, cache.at = list, time.Now()
	return list, nil
}

// CanRequest says whether version could be asked for: this install updates
// itself and the version is newer than the one running.
func (k *Checker) CanRequest(version string) error {
	if k.RequestFile == "" {
		return errors.New("this installation cannot update itself; install the new release with deploy/install.sh")
	}
	if !release.Valid(version) || !release.Valid(k.Current) || release.Compare(version, k.Current) <= 0 {
		return fmt.Errorf("%s is not newer than the installed %s", version, k.Current)
	}
	return nil
}

// Request asks the root updater to install version.
func (k *Checker) Request(version string) error {
	if err := k.CanRequest(version); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(k.RequestFile), 0o750); err != nil {
		return err
	}
	tmp := k.RequestFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(version+"\n"), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, k.RequestFile)
}

// RequestWithBackup is the panel's update path: a copy of everything first
// (a release may change the database, and the backup is the way back), then
// the request the root updater acts on. backup may be nil.
func (k *Checker) RequestWithBackup(ctx context.Context, version string, backup func(context.Context) (string, error)) (string, error) {
	name := ""
	if backup != nil && k.CanRequest(version) == nil {
		var err error
		if name, err = backup(ctx); err != nil {
			return "", fmt.Errorf("the backup before updating failed, so nothing was installed: %w", err)
		}
	}
	return name, k.Request(version)
}

// ApplyRequest is run by the root updater: it reads the requested version,
// removes the request, and installs it over target when it is newer than
// current. It returns the version installed, or "" when there was nothing to do.
func ApplyRequest(ctx context.Context, c *release.Client, requestFile, current, target string) (string, error) {
	// The request lives in a directory the service user owns, and this runs as
	// root: accept only a small regular file, and never echo its content.
	st, err := os.Lstat(requestFile)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer os.Remove(requestFile)
	if !st.Mode().IsRegular() || st.Size() > 128 {
		return "", errors.New("ignored an update request that is not a small regular file")
	}
	f, err := os.OpenFile(requestFile, os.O_RDONLY|syscallNoFollow, 0)
	if err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(f, 128))
	f.Close()
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(string(b))
	if !release.Valid(version) {
		return "", errors.New("ignored an update request that is not a release version")
	}
	if !release.Valid(current) || release.Compare(version, current) <= 0 {
		return "", fmt.Errorf("ignored a request for %s: not newer than the installed %s", version, current)
	}
	return version, c.Install(ctx, version, target)
}
