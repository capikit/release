# release

Signed releases for Go programs that are published on GitHub.

| Package | What it does |
|---|---|
| `release` | Finds the releases of a program, checks who signed them, downloads, tries and installs them, and puts the last one back |
| `release/autoupdate` | How a program that runs as a service updates itself: the request, the health after the restart, the result, and the schedule |
| `release/signing` | The command that makes the key of the releases and signs with it |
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

[AGENTS.md](AGENTS.md) says how it is changed. The licence is [Apache-2.0](LICENSE).
