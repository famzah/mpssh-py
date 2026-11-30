`mpssh.py` executes an SSH command simultaneously on many hosts. You can also use it to securely transfer files to or from many hosts in parallel using `rsync` over SSH. The list of hosts is read from a file. You need to be able to authenticate to those hosts without prompts, for example with public key authentication or Kerberos.

Each host entry must be an IPv4 address, an IPv6 address (optionally with a zone ID, like `fe80::1%eth0`), or a hostname made of letters, digits, `.`, `_` and `-` that starts with a letter, digit or `_`. IPv4 addresses must be in the usual dotted-decimal form, so shorthand, octal, or hex forms like `1.2.3`, `010.1.1.1` or `0x7f.0.0.1` are rejected. Write IPv6 addresses without brackets. Ports and usernames are not accepted in the host list; set them with a `~/.ssh/config` alias instead. `mpssh.py` checks the whole list before starting any commands, for SSH, push, and pull alike. Host entries are passed to `ssh` and `rsync` unchanged, except that IPv6 addresses are put in brackets for `rsync`. These rules also keep rsync pulls in the intended per-host directory, whose name comes from the host entry.

For SSH, `push` and `pull`, login names may contain only ASCII letters, digits, `.`, `_` and `-` and must start with a letter, digit or `_`. This rule applies to both `-u`/`--user` and the current account name used by default.

## Parallel SSH command execution

Executing the same command in parallel saves time when you work with hundreds of hosts. The output of both STDOUT and STDERR, as well as the exit code from each host are displayed in a convenient way on the console.

`mpssh.py` exits with status `0` when all hosts succeed and `1` if any host fails. With `--ignexit`, only SSH failures affect the overall exit status. Ordinary remote command failures still count in the summary, and their per-host exit codes are suppressed.

You can see a sample output at the following page: [Sample-output-of-"mpssh.py"](https://github.com/famzah/mpssh-py/wiki/Sample-output-of-%22mpssh.py%22)

`mpssh.py` executes the standard "ssh" binary from the OpenSSH package. You can control the settings (username, port, hostname) for each host by creating an entry in the "~/.ssh/config" file, as explained by the man page of "ssh_config(5)". You can also define global SSH connect settings in this config file like Connection timeout value, allowed SSH protocol, etc. Alternatively you can specify them as a command-line argument too.

The behavior of `mpssh.py` can be altered by various command-line options.

## Parallel file transfers

Use `push` to send files to the hosts or `pull` to fetch files from them. Both require `rsync` on the local and remote machines. Run `mpssh.py push --help` or `mpssh.py pull --help` for transfer usage.

```sh
./mpssh.py -f hosts.txt -u deploy push -av -- ./local/{a,b} /remote/
./mpssh.py -f hosts.txt -u deploy pull -av -- /remote/{a,b} ./backup/
```

Put `mpssh.py` options before `push` or `pull` and `rsync` options after the direction. Use exactly one standalone `--` before the sources and destination, even when supplying zero `rsync` options. `mpssh.py` uses `rsync`'s transfer defaults.

Before starting transfers, the header shows the `rsync` command once, using `<host>` in place of the host name. Arguments are quoted for Bash. Use `--verbose` to also show the `RSYNC_RSH` value passed to `rsync`, or `--noheader` to suppress the header.

The command names `push` and `pull` are reserved for `rsync`. To run a remote command with either name, specify its full path, such as `/usr/local/bin/push`.

The default transport is `ssh -o BatchMode=yes`, which disables SSH prompts. `mpssh.py` sets it through the `rsync` subprocess's `RSYNC_RSH` environment variable. An existing `RSYNC_RSH` takes precedence over the default. Place `rsync`'s `-e` or `--rsh` after `push` or `pull` to override both. Use `~/.ssh/config` for host-specific SSH settings. The `mpssh.py` options `-S`/`--sshbin` and `-O`/`--sshopt` are only available in SSH command mode. After `push` or `pull`, `-S` and `-O` are passed to `rsync`.

If a source or destination contains a colon before its first slash, prefix it with `./` (for example, `./report:2026`) or use an absolute path. `mpssh.py` rejects the ambiguous form because `rsync` can interpret it as a host or daemon address.

Push uses the same remote destination on every host. Pull uses a separate `<destination>/<host>/` directory per host. Create the base directory before pulling, or pass `rsync`'s `--mkpath` on versions that support it.

`mpssh.py` exits with status `1` if any transfer fails. `--ignexit` suppresses per-host `rsync` exit codes and ignores them in the overall status. Launch errors and signal termination still cause failure.

## Preview commands

Use `--dry-run` to print the generated command for each host. For transfers, place it before `push` or `pull` to preview the commands locally. Use `--noheader` for the preview alone. Place `--dry-run` after the direction to pass it to `rsync` for a transfer preview.

```sh
./mpssh.py -f hosts.txt --dry-run 'uptime'
./mpssh.py -f hosts.txt --dry-run pull -av -- /remote/a ./backup/
./mpssh.py -f hosts.txt pull -av --dry-run -- /remote/a ./backup/
```

## About `mpssh.py`

`mpssh.py` is a Python fork of the "[mpssh](https://github.com/ndenev/mpssh)" project, originally written in C. The motivation to rewrite it in Python is based on several factors:

1. New versions of `mpssh.py` will be fully backward-compatible and new features will be available only by enabling them with a command-line argument.
1. Python is easier to maintain and practically not so slow when working with hundreds of hosts.
1. Python is very portable across UNIX platforms.
1. Unit tests make sure that backward-compatibility is kept and hopefully reduce bugs too.

Review the [Wiki pages](https://github.com/famzah/mpssh-py/wiki) for more info.
