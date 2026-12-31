# release

Signed releases for Go programs that are published on GitHub.

| Package | What it does |
|---|---|
| `release` | Finds the releases of a program, checks who signed them, downloads, tries and installs them, and puts the last one back |
| `release/autoupdate` | How a program that runs as a service updates itself: the request, the health after the restart, the result, and the schedule |
| `release/signing` | The command that makes the key of the releases, signs what is published and brings signed files |
| `release/cmd/pack` | Compresses the files that a binary carries, always to the same bytes |

The program says who it is, once:

```go
//go:embed release.pub
var key string

var Program = release.Program{Name: "shop", Repository: "ana/shop", Key: key}
```

Then it installs a version in the place of the file that runs:

```go
c := release.Client{Program: Program}
latest, err := c.Latest(ctx)
// ...
err = c.Install(ctx, latest.Version, "/usr/local/bin/shop")
```

`Install` refuses what the key did not sign for that program and that version. To show or ask something between its steps, call `Check`, `Fetch`, `Try` and `Replace`.

A release of another repository, which `Client.Repository` names, is taken without a signature when `Client.Key` is empty.

## Sign and publish

GitHub builds a version and publishes it as a pre-release. Whoever has the key builds the same version on their computer, and signs it only when the files are the same. `release/signing` does all of that. A program has a small command, `tools/release/main.go`:

```go
func main() {
	signing.Tool{
		Program:   update.Program,
		PublicKey: "internal/update/release.pub",
		KeyFile:   "shop/release.key", // in the folder of settings of the person
		Variable:  "SHOP_RELEASE_KEY", // or the file that this names
		Build:     []string{"make", "release", "VERSION=$VERSION"},
	}.Main()
}
```

People only type `make`:

```make
new-key: ## Make the key that signs the releases, once
	@go run ./tools/release new-key

sign-release: ## Sign a published release: make sign-release VERSION=v1.2.3
	@go run ./tools/release sign '$(VERSION)'
```

- `new-key` makes the key, closed with a password, and writes its public half in the repository. It never takes the place of a key that exists.
- `sign VERSION` asks for the password first, and then nobody has to wait. It builds the tag in a temporary copy, with the Go of its `go.mod`, compares the `SHA256SUMS`, signs it and sends the signature. A version that is not a trial (`v1.2.3-rc.1`) becomes the latest one. A tag that is not in the history of `main` is refused before anything is built: the branch is protected by review, and a tag is not.
- `fetch VERSION DIRECTORY` brings the files that the sums name, and only when the key signed them for that program and version. What the sums do not name does not come.

`Build` leaves its files, with their `SHA256SUMS`, in `dist/release`, or in `Output`. The tool needs `git` and `gh`, already signed in.

### What a program can add

| Field | For |
|---|---|
| `AlsoIn` | other files that have the public key, such as an installer: `{File: "deploy/install.sh", Pattern: "SHOP_KEY:-([^}]+)}"}`. `new-key` writes in them, and nothing is signed while one has another key |
| `Password` | the variable that has the password, to sign without a terminal. The commands that it runs do not see it |
| `Prepare` | commands that `Build` needs before it. They run at the same time |
| `Before` | a function that can refuse a version, for example because a list has to be published first |
| `Lists` | what is signed besides the versions |

A list is one more word of the command. It is made from a clean copy of `main` and goes to a pre-release with a fixed tag, which is never the latest version:

```go
Lists: []signing.List{{
	Name: "templates", File: "templates.signed",
	Title: "Templates", Notes: "The signed list of templates. This is not a version of shop.",
	Build: func(ctx context.Context, w *signing.Work) (list []byte, said string, err error) {
		old, err := w.Published(ctx, "templates", "templates.signed")
		if err != nil && !errors.Is(err, release.ErrMissing) {
			return nil, "", err
		}
		// Make the next list from w.Dir. With nothing new, give no list and say why.
	},
	Sign: func(ctx context.Context, w *signing.Work, list []byte, key minisign.PrivateKey) ([]byte, error) {
		return minisign.SignWithComments(key, list, "shop templates 4", ""), nil
	},
}},
```

What changes is shown before the password is asked for. The files that `Build` and `Sign` leave in `w.Out` go up before the list. One that was published before never changes, unless `Replace` names it.

### In a workflow

An image takes the signed files, and compiles nothing:

```yaml
- uses: actions/setup-go@v7
  with:
    go-version-file: go.mod
- run: go run ./tools/release fetch "$VERSION" signed
  env:
    GH_TOKEN: ${{ github.token }}
```

[AGENTS.md](AGENTS.md) says how it is changed. The licence is [Apache-2.0](LICENSE).
