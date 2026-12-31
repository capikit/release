# AGENTS.md

For everyone who changes the code of **release**, people and AI agents. What is the same in every repository of the
family is in [the standard of capikit](https://github.com/capikit/.github/blob/main/STANDARD.md). Here:

- **It knows no program by name.** Names, folders and settings are given by who uses it.
- **It does one thing.** What only one program needs stays in that program.
- Before 1.0.0 a name can change. The tools of capikit that use it are corrected together.
- **A check of a signature is never made weaker.** `release` refuses the key of another, another program,
  another version, a changed file and a release that is not signed, and `TestReleasesAreSigned` has all of
  these. A program that does not say its key is refused.
- **`autoupdate` runs as root on a folder that the service's user owns.** What it reads there has a limit
  and is a regular file, and what it writes never follows a link.
- **`signing` signs only what is in main, was built here and is the same as what was published.** Nothing of a
  version runs before it is known to be in main, and git failing is never an answer. The password is never
  in an argument, a message, or the environment of a command that it runs, and a key never takes the place of
  another.
- In `signing`, `gh` and `git` go through `runner`. The tests have their own `gh`, and use nothing of the
  network or of the person's settings.
- Making or opening a real key takes 1 GB of memory for some seconds. Only `TestFromTheKeyToTheFiles` does it;
  the other tests of `signing` have a key that was never in a file.
- Nothing private in the code, the tests or the messages. No target of the Makefile deletes files.

`make build`, `make test`, `make cover` (the total coverage) and `make check` (all the checks).
