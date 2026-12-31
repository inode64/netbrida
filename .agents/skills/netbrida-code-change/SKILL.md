---
name: netbrida-code-change
description: >-
  Use when adding, extending, fixing, refactoring or deduplicating netbrida
  code: a function of a device or of the network, a parameter, a device type or
  family, a LAN audit or one of its findings, the monitor, a configuration key,
  a command, an MCP tool, prompt or resource, a metric, or a transport such as
  web, console, SNMP or SIP. Also when hunting logic errors in netbrida. Lists
  where things are, what has to change together, the omissions that no test
  reports, the mistakes that reviews keep finding, the linters that fail most
  and the quickest checks.
---

# Changing the code of netbrida

This skill is about getting a change complete and right at the first attempt.

The repository is public. Code, tests, documents and commit messages never name a host, client, address or
credential of a real network: use `192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`, MAC addresses
`00:00:5e:00:53:xx` and names such as `sw1`. A captured page or walk is rewritten by hand before it becomes a
fixture. `make privacy-check` only knows the names of one fleet.

## Find the code

- One function is one `action.Spec`: what it does, for which families, at which level and with which parameters.
  `internal/cli` and `internal/mcpserver` publish every `Spec` of `internal/catalog/catalog.go`; neither has code
  for a particular function.
- `internal/device/<type>/<family>/` holds the functions of a family, `internal/device/network` those of the
  network (one file per function or audit), `internal/transport` the protocols and `internal/monitor` the daemon
  that runs the audits.
- `internal/action/action.go` says what a function gets in its `Request`, and `sessions.go` how logins are shared.
- `README.md` is the only manual, and long: find the heading with `grep -n '^#'` and read that section.
- Start from the closest existing feature and the commit that added it: `git log --oneline -S'"canary-audit"'`,
  then `git show --stat`.

Use these instead of writing them again:

| Need | Use |
| --- | --- |
| A function several types have, such as `backup` | The `…Spec` constructors of `device/uniform` or `switches` |
| Print a table, a list of ports, a JSON object, a time | `uniform.PrintTable`, `PrintPorts`, `PrintJSON`, `LocalTime` |
| Log in to the web of a switch | `switches.With`, `WithSession`; `Ending` when a reboot ends the session |
| Log in to anything else, and log out | `action.Keep`, `action.Logout` |
| Run console commands | `switches.Transcript` and `Answers`, `uniform.Console`, `uniform.Shell` |
| Change a password; wait for a reboot | `device/passwd`; `reach.Bounce`, `switches.WaitBack` |
| Read an SNMP table | `snmpclient.ReadTable`; `Unordered` and `Refreshed` for agents that need them |
| Read or write a backup | `internal/backups`, `uniform.SaveBackup`, `ReadRestore` |
| Replace or update a file that several processes write | `internal/filelock` |
| Wait; connect to a device by name | `sleep.For`; `hostlookup.Dial` |
| Ask many devices at once | `forEach` and `parallel` of `device/network` |
| Read a bounded parameter, leave a note | `bounded`, `duration` and `noter` of `device/network` |
| Fakes | `switchtest`, `snmpfake`, `dnsfake`, `arpcaptest`, `ipcaptest`; `newAudit` for the audits |

## What changes together

*Caught* is what a test or a linter reports when it is missing. Nothing reports what is *silent*, not even
`make check`: go through it by hand.

- **Function.** Caught: a name that a README does not tell, a level or parameters that differ between the families of
  one type, and a level other than the one `functionLevels` lists in `internal/catalog/catalog_test.go`. Decide that
  one by what the function does to the device: a write listed as `read` in both places passes every test. Silent: the
  row of the family in the table of README.md when it gains a function others already have.
- **Parameter.** All silent: README.md, one that the function never reads, and a secret declared `action.String`
  instead of `action.Secret`, which then shows in the MCP call log. Names use `snake_case`; the command line
  turns `_` into `-`. `values` in `internal/cli/complete.go` completes some by name.
- **Family.** Silent: a name in `Names()` or `Kind()` without its package in `internal/catalog/catalog.go`, its
  row and text in README.md, `examples/netbrida.yaml`, and for a switch its page in `classify` and its login in
  `NewSet`.
- **Device type.** Caught: the `switch` of `fleet.go`. Silent: the types that need no user (`validate` in
  `config.go`), the lists of types in README.md, in `instructions` of `mcpserver.go` and in `cmd/netbrida/main.go`,
  and the example.
- **LAN audit.** Caught: its name in README.md. Silent: its place in the monitor. If the monitor runs it, add it to
  `audits()` in `internal/monitor/track.go` in the right order, to `byDefault` and `tracked` when they differ, to
  `TestMonitorFindsTheLANAudits`, and to the three lists of audits of README.md (Monitor, its findings, and the
  JSON object). See also the prompt `lan_problem`.
- **Kind of finding.** Silent: its case in `problem()` of `internal/device/network/lan.go`. The default joins every
  field, so a finding whose port or address changes becomes a new problem, and a new notice, on each run.
- **Key of the configuration.** An unknown key is an error, so a typo is caught. Silent: its validation, both
  READMEs and `examples/netbrida.yaml`.
- **Command.** Silent: `usageText`, `candidates` in `complete.go`, and `reservedNames()` in `config.go`, without which
  a device of that name can no longer be reached. Once a README shows it, `acceptCommand` in its test must know it.
- **MCP prompt.** Caught: how many there are, and a tool that does not exist if it is of a switch, UPS, BMC, radio or
  the network; the pattern of that test leaves out the other types. Silent: `instructions` and README.md.
- **Metric.** Caught, for those of the monitor: `internal/monitor/testdata/metrics.prom`. Silent: its row in README.md.
- **Exit status.** Check the binary as well as the returned error. Monitoring reads 0 for success, 1 for failure
  (including `action.ErrArguments` from a function), 2 for `cli.ErrUsage` and 3 for `action.ErrFindings`
  from a strict check or `monitor --once` with open problems at or above the notification threshold.
  A failed audit or final state write makes `monitor --once` exit with 1. Check `net monitor-events --strict`
  separately, as its severity filter defaults to `warning` even when the monitor only notifies alerts.
- **Output.** `net clock`, `net time-sync` and `contain` read back the text of `clock` and `interfaces`
  (`uniform.Drift`, `RuleDiffers`, `ReadPorts`), and the monitor the JSON of the audits. Add fields; do not
  rename them.
- **README.md and README.es.md.** Caught: headings, code blocks and table rows that only one has, commands that do not
  parse and examples that do not load. Silent: a paragraph changed in only one.
- **Package only tests use.** Caught by `make deadcode` until it is in the list of `tools/check-deadcode.sh`.

A new import from outside the standard library fails `depguard`. The SQLite, MCP, YAML, SSH, FTP and SNMP libraries
each have one package that may import them: go through it.

## Mistakes that reviews keep finding

- **Believing the answer instead of the device.** A switch answers `200` or `Success` and changes nothing. After a
  write, read the value again and fail with `ErrUnexpected` when it is not the one asked for. When the connection
  is lost during the change, say that it is not verified; do not report success or failure.
- **Judging a console by its echo.** The command that was typed is in the transcript, and so are log lines in the
  middle of a prompt. Look only at `switches.Answers` or after the last echo.
- **Saving what is no backup.** A login page, an error page, an empty body or one cut short is not a configuration.
  Check what every configuration of that family has before saving, and refuse the same in `restore`.
- **Adding a backup format.** Keep `backupName` in `internal/backups/latest.go`, the format test and both
  READMEs in sync with the suffix passed to `uniform.SaveBackup`. Check that the name cannot select a backup
  of another device or a manual download. Device names can end in a timestamp or `-download`.
- **Taking a part for the whole.** A walk that ends with an error is not a table, a switch that did not answer is not
  a switch without the port, and an empty table may be an agent that did not fill it yet. Return the error, or put
  the device in `unanswered` and leave a note. Never close a problem or report an absence from a partial reading.
- **Hiding a partial failure.** A function over many devices that fails on one finishes the others and then fails.
- **Leaving a session open.** Devices allow few. Log out also when the work failed and when `ctx` ended, which needs
  a context of its own: that is what `action.Logout` does. A read is tried again with a new login; a change is not.
- **A timeout from the wrong clock.** The end of `ctx` is not a device that went down for a reboot. Check
  `ctx.Err()` before reading a failure as an answer.
- **Letting a secret out.** `req.Password` and `req.Community` register what they read. A session token, a key found
  in a page or a password the device sends back needs `req.Masker.Add` before the first output. Mask before
  truncating, and write JSON in one piece with `uniform.PrintJSON`. Use plain Go `string` for text from a
  device, including map keys. Defined string types, custom marshalers and `json.RawMessage` can bypass
  the string masker. Mask them explicitly and test the encoded report if you need them.
- **Showing devices the client may not see.** A network function filters with `req.Reads(device)`, or
  `req.Allows(device, config.LevelBackup)` when it reads backups. That includes the names in a note or a finding, and
  needs its test, as `TestLoopAuditDoesNotNameASwitchTheCallerMayNotRead`. For stored reports, apply
  `req.HideUnread()` to delivery errors too. Check the table and JSON with a restricted client. In history,
  test both findings and events with `--where` and `--limit 1`. A word shared by a hidden name and its
  replacement must never match on its own. The visible port must remain searchable.
- **Connecting before checking.** Refuse a wrong argument before the login, with `action.ErrArguments` and the values
  it takes. An argument that `Change.Asked` does not know counts as a change.
- **Writing from a function that reads.** `LevelRead` changes nothing on the device. The state of the audits on this
  host is the only thing it writes.
- **Only IPv4, or only one form.** A MAC address comes as octets, as text or with dashes, an index in any order,
  an IPv6 address with its zone. Normalize where it enters.
- **Repeating what changes.** Two processes update the state and the configuration at once: use `filelock.Update`,
  not a read followed by a write.
- **Generalizing one firmware.** The comment says which model and version answered so. A defect seen on a device gets
  a test with that answer, rewritten without its data.

## Linters that fail most

`bin/golangci-lint run --fix ./internal/PKG/...` repairs blank lines (`wsl_v5`, `nlreturn`), formatting and the order
of struct fields. **It deletes the comments of the fields it moves**: when `fieldalignment` complains about a struct
with comments, move the fields by hand, pointers and strings first, small numbers and booleans last.

- `exhaustruct_v5`: every literal gives every field, in tests too. A field added to `functions` of `device/network`
  or to `action.Spec` has to be added to each literal; `nil` or `false` will do.
- `goconst`: the third use of a string needs a constant, and tests count. Look for the one that exists.
- `errcheck`: `_ = f()` is not accepted. Return the error or join it. `//nolint:errcheck // reason` is for a close
  after reading, or an error that another one already explains.
- `gocognit`, `gocyclo` and `cyclop` stop at 15, `funlen` at 60 lines: split the fake HTTP handlers of the tests too.
- `mnd` wants a named number, `varnamelen` longer names, `noinlineerr` the error on its own line instead of
  `if err := …`, `lll` 120 columns, `funcorder` exported methods first, and `tagliatelle` JSON in `snake_case`.
- `gosmopolitan` refuses `time.Local`: use `uniform.LocalTime`. `gochecknoglobals` refuses variables other than
  errors and compiled regular expressions: write a function that returns the value.
- `revive` and `gocritic` refuse a variable named like an import, such as `config`, `web` or `history`.
- `nolintlint` refuses a `//nolint` that nothing needs, or one without its linter and reason.

## Tests

- A fix has a test that failed before it. Run that test without the fix and see it fail.
- Fake the device, not the function: an `httptest` server or a console that answers as the device did and records what
  it was sent. Check both what was printed and what was sent, and that a refused run sent nothing.
- For a connection refusal, keep the port reserved without listening through the last retry, as in
  `TestWaitVersionTellsWhyItDidNotReadIt`. A parallel test can claim a closed server's port.
- Cover the refused change, the answer cut short, the device that stops answering and the cancelled `ctx`, not only
  the change that works.
- No test waits for real time: `testing/synctest`, or the `now` and `wait` of the package. No test asks the network of
  the host either: a nil seam of `functions` panics, so give a fake for each one used.
- `t.Parallel()` in every test, `t.Context()` for the context, and package `x_test` unless it needs what is not
  exported, which goes in `*_internal_test.go`.
- A parser of what a device sends deserves a `Fuzz…` target; `make fuzz-smoke` finds it by itself.

## Check quickly

While working, for the package that changed (a few seconds):

```sh
go test ./internal/device/switches/dgs1210/
bin/golangci-lint run ./internal/device/switches/dgs1210/...
```

When the change is complete, the tests that compare the documents, the catalog and the monitor, and then the gate:

```sh
go test ./internal/catalog/ ./internal/cli/ ./internal/mcpserver/ ./internal/config/ ./internal/monitor/
make -k check > /tmp/netbrida-check.log 2>&1; echo "exit $?"
grep -nE '^(--- FAIL|FAIL|make.*Error)|\.go:[0-9]+:[0-9]+: ' /tmp/netbrida-check.log
```

- `make check` runs `make tools` when the pinned tools are missing from `bin/` or `tools/versions.mk` changed.
- `make lint-production` and `make deadcode` report what only tests use: remove it, or move it to the tests.
- `make markdown` does not look into hidden directories. After changing this file, run
  `bin/node/node_modules/.bin/markdownlint --config .markdownlint.yml .agents/skills/*/SKILL.md`.
- A function that writes to a device is only proved on that device. Say so, and do not try it on a real one unless
  asked to.

Commits follow Conventional Commits with the area as scope, such as `fix(network): …` or `feat(phone): …`, one per
task. The body says what went wrong, when, and what the user saw.
