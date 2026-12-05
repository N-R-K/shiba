# shiba

`shiba` watches IMAP mailboxes and a local Maildir, running `mbsync` when either changes.
Remotes are observed via IMAP IDLE protocol, local via `inotify`.
This allows for lower latency fetches compared to a loop syncing in fixed
intervals.

## Usage

Set up a config file with at least one target.

```ini
[target:primary]
host = imap.example.com
user = you@example.com
password_file = ~/.config/shiba/password
maildir = ~/Mail/primary
```

Your `~/.mbsyncrc` must define a matching channel named `primary` with a `Pass`
or `PassCmd`, so `mbsync` does not prompt.

Then start the watcher on that target:

```console
$ shiba primary
```

Ideally, `shiba` should be invoked via a service manager so that it's properly
supervised.

The config file defaults to `$XDG_CONFIG_HOME/shiba/shiba.conf` when
`XDG_CONFIG_HOME` is an absolute path, and `$HOME/.config/shiba/shiba.conf`
otherwise; it may be overridden via cli `-C` flag.

See [shiba(1)](etc/shiba.1) and [shiba.conf(5)](etc/shiba.conf.5) for more
detailed information.

## Dependencies

- Build time:
  - C11 compiler and make
  - mbedtls v4 headers and libraries, either system-provided or vendored by `make mbedtls`.
- Runtime:
  - `mbsync` in `PATH`
  - posix platform with inotify support

## Building

Run `make mbedtls` to download and build mbedtls v4.3.0 locally under
`third_party/` and link against it statically:

```console
$ make mbedtls
$ make
```

Fetching and building the vendored library needs cmake, curl/wget, tar, and a
SHA-256 checksum tool (`sha256sum`, `shasum` or `openssl`).

Alternatively you can use the system installed mbedtls v4:

```console
$ make MBEDTLS_CPPFLAGS="$(pkg-config --cflags mbedtls)" \
      MBEDTLS_LIBS="$(pkg-config --libs mbedtls)"
```

## Installing

`make install` installs the binary and manpages; run it as root or set `PREFIX`
to a writable location. `PREFIX` defaults to `/usr/local`:

```console
# make install
```
