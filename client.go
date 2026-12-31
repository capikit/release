package release

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"aead.dev/minisign"
)

// Release is a published version.
type Release struct {
	Version     string    `json:"version"`
	Name        string    `json:"name"`
	Notes       string    `json:"notes"`
	URL         string    `json:"url"`
	PublishedAt time.Time `json:"publishedAt"`
}

// Client talks to GitHub releases.
type Client struct {
	Program Program
	// Repository, when set, is where to look instead of the program's own.
	Repository string
	// Key is the minisign public key of that other repository's releases. Without
	// it they are taken with their sums alone. Those of the program's own
	// repository always need a signature.
	Key  string
	HTTP *http.Client
	// API and Download default to GitHub; tests point them elsewhere.
	API, Download string
	// Progress, when set, is told each step of Install as it starts, and
	// how far the download is.
	Progress func(Step)
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 5 * time.Minute}
}

func (c *Client) repo() string {
	// GitHub takes names in any case.
	if c.Repository == "" || strings.EqualFold(c.Repository, c.Program.Repository) {
		return c.Program.Repository
	}
	return c.Repository
}

// key is the public key releases must be signed with: Client.Key, or else the
// program's for its own repository. nil means signatures are not asked for,
// which only happens for another repository.
func (c *Client) key() (*minisign.PublicKey, error) {
	if err := c.Program.check(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(c.Key) == "" && c.repo() != c.Program.Repository {
		return nil, nil
	}
	k, err := c.Program.PublicKey(c.Key)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// published is a release as GitHub tells it.
type published struct {
	Tag         string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	URL         string    `json:"html_url"`
	PublishedAt time.Time `json:"published_at"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	Assets      []struct {
		Name string `json:"name"`
	} `json:"assets"`
}

func (p published) release() Release {
	return Release{Version: p.Tag, Name: p.Name, Notes: p.Body, URL: p.URL, PublishedAt: p.PublishedAt}
}

func (p published) signed() bool {
	for _, a := range p.Assets {
		if a.Name == SignatureFile {
			return true
		}
	}
	return false
}

// ask reads what GitHub's API says about the releases into v.
func (c *Client) ask(ctx context.Context, path string, limit int64, v any) error {
	api := c.API
	if api == "" {
		api = "https://api.github.com"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+"/repos/"+c.repo()+"/releases"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", c.Program.Name+"-update")
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errors.New("no published release found")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("release lookup: %s", resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(v)
}

// Releases lists the published releases, newest first: drafts, pre-releases,
// tags that are not release versions and what is not signed are left out. It
// reads one page of GitHub's list (the most recent releases), which is all an
// update offers.
func (c *Client) Releases(ctx context.Context) ([]Release, error) {
	k, err := c.key()
	if err != nil {
		return nil, err
	}
	var list []published
	if err := c.ask(ctx, "?per_page=50", 16<<20, &list); err != nil {
		return nil, err
	}
	out := []Release{}
	for _, r := range list {
		if r.Draft || r.Prerelease || !Valid(r.Tag) {
			continue
		}
		if k != nil && !r.signed() {
			continue // not signed (yet): it would be refused
		}
		out = append(out, r.release())
	}
	slices.SortStableFunc(out, func(a, b Release) int { return Compare(b.Version, a.Version) })
	return out, nil
}

// Latest returns the newest published release (pre-releases excluded).
func (c *Client) Latest(ctx context.Context) (Release, error) {
	// A release is published some minutes before it is signed: until then
	// the newest signed one is the latest.
	if k, err := c.key(); err != nil {
		return Release{}, err
	} else if k != nil {
		list, err := c.Releases(ctx)
		if err != nil {
			return Release{}, err
		}
		if len(list) == 0 {
			return Release{}, errors.New("no signed release found")
		}
		return list[0], nil
	}
	var r published
	if err := c.ask(ctx, "/latest", 4<<20, &r); err != nil {
		return Release{}, err
	}
	if !Valid(r.Tag) {
		return Release{}, fmt.Errorf("latest release has an unexpected tag %q", r.Tag)
	}
	return r.release(), nil
}

// ErrMissing is for a file that a release does not have.
var ErrMissing = errors.New("404 Not Found")

// File brings a small file of a release, or of another tag of the repository.
// Nothing is checked: whoever asks checks what comes.
func (c *Client) File(ctx context.Context, tag, name string, limit int64) ([]byte, error) {
	var b bytes.Buffer
	if err := c.get(ctx, tag, name, &b, limit, nil); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// get writes a file of a release to w. through, when there is one, sees what
// comes, and how much there is to come (-1 when it is not known).
func (c *Client) get(ctx context.Context, tag, name string, w io.Writer, limit int64, through func(io.Reader, int64) io.Reader) error {
	base := c.Download
	if base == "" {
		base = "https://github.com"
	}
	url := base + "/" + c.repo() + "/releases/download/" + tag + "/" + name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.Program.Name+"-update")
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("download %s: %w", url, ErrMissing)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", url, resp.Status)
	}
	body := io.Reader(resp.Body)
	if through != nil {
		body = through(body, resp.ContentLength)
	}
	n, err := io.Copy(w, io.LimitReader(body, limit+1))
	if err == nil && n > limit {
		err = fmt.Errorf("download %s: larger than expected", url)
	}
	return err
}
