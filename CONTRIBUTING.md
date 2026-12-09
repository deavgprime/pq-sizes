# Contributing

Corrections and additional measurements are welcome.

## A result looks wrong

Open an issue with the command you ran, your Go version (`go version`), your platform, and the output you got next to the line in `results/` it disagrees with.

## Adding a measurement

1. Add the code under `cmd/` or `limits/`. Go code uses the standard library only.
2. Make `limits/run.sh` write its output to a file in `results/`.
3. Add the result to the README, with the versions it was measured on and what it does not cover.

A measurement belongs here only if anyone can rerun it with one command. Documented defaults that were not measured are labelled as such.

## Checks

```bash
gofmt -l . && go vet ./... && go test -race -shuffle=on ./...
```

Commits and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org/), for example `fix: count the record header in ClientHello size`.
