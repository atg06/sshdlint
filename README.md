# sshdlint

Offline hardening checker for OpenSSH server configuration (`sshd_config`).
It reads a local file, reports weak settings with a severity and line number,
and exits non-zero when it finds problems, so it fits in CI or config reviews.

- Python 3.10+, standard library only, no dependencies.
- Reads local files only. No network access, does not run `sshd`, does not
  touch keys or other files.

## Install

```sh
pip install git+https://github.com/atg06/sshdlint
```

Or from a clone: `git clone https://github.com/atg06/sshdlint && cd sshdlint && pip install .`

> **Install only from this GitHub repository.** We have no PyPI account, so `sshdlint` is not on PyPI. A package with the same name there is not ours; do not use `pip install sshdlint`.

Without installing, run it from the project folder with `python -m sshdlint`.

## Usage

```sh
sshdlint                                  # checks /etc/ssh/sshd_config
sshdlint path/to/sshd_config other.conf
sshdlint --format json sshd_config
sshdlint --min-severity medium sshd_config   # hide low/info
sshdlint --fail-on high sshd_config          # exit 1 only for high findings
sshdlint --no-defaults sshd_config           # only explicitly set options
sudo sshd -T | sshdlint -                    # effective config from standard input
```

Example output:

```
sshd_config:3: HIGH SSHD001 PermitRootLogin allows root login with a password
sshd_config:-: MEDIUM SSHD003 PasswordAuthentication is enabled; prefer public key authentication (OpenSSH default; not set explicitly)
sshd_config:12: MEDIUM SSHD003 [Match Address 10.0.0.0/8] PasswordAuthentication is enabled; prefer public key authentication
```

Exit codes: `0` no finding at or above `--fail-on` (default `medium`),
`1` findings found, `2` file could not be read.

## Checks

| Rule | Severity | Condition |
|------|----------|-----------|
| SSHD001 | high | `PermitRootLogin yes` |
| SSHD002 | high | `PermitEmptyPasswords yes` |
| SSHD003 | medium | `PasswordAuthentication yes` (also the OpenSSH default) |
| SSHD004 | medium | `HostbasedAuthentication yes` |
| SSHD005 | medium | `IgnoreRhosts no` |
| SSHD006 | medium | `PermitUserEnvironment yes` |
| SSHD007 | medium | `StrictModes no` |
| SSHD008 | low | `X11Forwarding yes` |
| SSHD009 | low | `GatewayPorts yes` / `clientspecified` |
| SSHD010 | low | `PubkeyAuthentication no` |
| SSHD011 | medium | `UsePrivilegeSeparation no` |
| SSHD012 | low | `LogLevel QUIET` |
| SSHD013 | info | `KbdInteractiveAuthentication yes` / `ChallengeResponseAuthentication yes` (also default) |
| SSHD020 | medium | weak `Ciphers` (CBC, arcfour, 3des, blowfish, cast128) |
| SSHD021 | medium | weak `MACs` (md5, sha1, umac-64, ripemd, -96) |
| SSHD022 | medium | weak `KexAlgorithms` (sha1 based, group1, ecdh-sha2-nistp*) |
| SSHD023 | medium | weak `HostKeyAlgorithms` (ssh-rsa with SHA-1, ssh-dss) |
| SSHD024 | medium | weak `PubkeyAcceptedAlgorithms` / `PubkeyAcceptedKeyTypes` (ssh-rsa with SHA-1, ssh-dss) |
| SSHD030 | low | `MaxAuthTries` above 4 (default 6) |
| SSHD031 | low | `LoginGraceTime` 0 or above 60s (default 120s) |
| SSHD032 | high | `Protocol` includes 1 |
| SSHD900 | info | line could not be parsed |
| SSHD901 | low | `Include` directive (not followed; shown by default so it is not missed) |

How the config is read:

- Keywords are case-insensitive; `Key value` and `Key=value` both work.
- Global section (lines before the first `Match`): like sshd, the first value
  of a keyword wins.
- Every line after a `Match` line belongs to a Match block until the end of
  the file. This includes `Match all`: it does not return to the global
  section, and values set under it override the global value for every
  connection. Settings inside Match blocks (including `Match all`) are checked
  separately and reported with the block as context, e.g. `[Match all]`.
  Defaults are never reported for Match blocks.
- `ChallengeResponseAuthentication` is treated as the deprecated alias of
  `KbdInteractiveAuthentication`, and `PubkeyAcceptedKeyTypes` as the old
  name of `PubkeyAcceptedAlgorithms`, as sshd does.
- Files are read as UTF-8; a leading byte order mark (BOM) is ignored.
- If one of several files cannot be read, the error goes to stderr, the other
  files are still checked and reported, and the exit code is `2`.
- For algorithm lists, `+` and `^` prefixes are checked, `-` (removal) is ignored.

## Limitations

- `Include` is not followed. Run sshdlint on included files separately
  (e.g. `sshdlint /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf`).
  Since each file is checked alone, "first value wins" across files is not
  modelled.
- Defaults are based on recent upstream OpenSSH. Distributions may ship
  different defaults or compile-time options; use `--no-defaults` if that
  produces noise.
- It checks the text of the file, not the running server. For the effective
  configuration, pipe `sshd -T` into it: `sudo sshd -T | sshdlint -`
  (or save the output to a file and check that).
- Algorithm rules (SSHD020-SSHD024) only check algorithms written in the file.
  If `Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms` or
  `PubkeyAcceptedAlgorithms` is not set, the compiled-in default list of your
  OpenSSH version is not checked.
- `Protocol` (SSHD032) and `UsePrivilegeSeparation` (SSHD011) only matter for
  old OpenSSH versions; current sshd ignores them. A finding there mostly
  means the config file is old and worth reviewing.
- Algorithm rules are a conservative list, not a full cryptographic review.
  Flagging `ecdh-sha2-nistp*` is a policy choice; ignore it if your policy
  allows NIST curves.
- Match conditions are not evaluated; the tool cannot tell which users or
  addresses a block applies to.
- This is a review aid, not a guarantee that a server is secure.

## Tests

```sh
python -m unittest discover -s tests -v
```

## License

Apache-2.0, see [LICENSE](LICENSE).

Previously released under MIT; since 2026-12-17 licensed under Apache-2.0.
