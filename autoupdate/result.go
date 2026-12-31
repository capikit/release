package autoupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/capikit/release"
)

// An update that does not come up must not leave the server down. The binary
// it replaces is kept; after the restart the updater asks the new server for
// its health, and if it does not answer with the new version in time the old
// binary goes back (release.Rollback) and the result says why. The app shows
// that result, so the administrator learns what happened without reading logs.

// WaitHealthy polls the server's health address until it reports version, or
// gives up after wait. The address is on this machine, so a certificate made
// for the public name is not checked. name is the one of the program.
func WaitHealthy(ctx context.Context, client *http.Client, url, name, version string, wait time.Duration) error {
	want := strings.TrimPrefix(version, "v")
	deadline := time.Now().Add(wait)
	last := errors.New("no answer")
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		res, err := client.Do(req)
		if err != nil {
			last = err
			continue
		}
		var h struct {
			Status  string `json:"status"`
			Version string `json:"version"`
		}
		err = json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&h)
		res.Body.Close()
		switch {
		case err != nil || res.StatusCode != http.StatusOK:
			last = fmt.Errorf("health answered %d", res.StatusCode)
		case strings.TrimPrefix(h.Version, "v") != want:
			last = fmt.Errorf("the server reports %s", h.Version)
		default:
			return nil
		}
	}
	return fmt.Errorf("%s %s did not come up in %s: %w", name, version, wait, last)
}

// Result is how the last update ended.
type Result struct {
	Version    string    `json:"version"` // the release asked for
	From       string    `json:"from"`    // what was installed before
	OK         bool      `json:"ok"`
	Error      string    `json:"error,omitempty"`
	RolledBack bool      `json:"rolledBack,omitempty"` // the previous version is running again
	At         time.Time `json:"at"`                   // when it ended
}

// ResultFile is where the updater leaves the Result, beside the request.
func ResultFile(requestFile string) string {
	return filepath.Join(filepath.Dir(requestFile), "result")
}

// WriteResult records how an update ended, now. The folder belongs to the
// service user and this runs as root: the file is created anew and never
// followed.
func WriteResult(requestFile string, r Result) error {
	r.At = time.Now()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	file := ResultFile(requestFile)
	if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscallNoFollow, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// readResult reads the last Result; nil when there is none or it is not one.
func readResult(requestFile string) *Result {
	st, err := os.Lstat(ResultFile(requestFile))
	if err != nil || !st.Mode().IsRegular() || st.Size() > 8<<10 {
		return nil
	}
	b, err := os.ReadFile(ResultFile(requestFile))
	if err != nil {
		return nil
	}
	var r Result
	if json.Unmarshal(b, &r) != nil || !release.Valid(r.Version) {
		return nil
	}
	return &r
}
