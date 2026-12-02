`mpssh.py` executes an SSH command simultaneously on many hosts. You can also use it to securely transfer files to or from many hosts in parallel using `rsync` over SSH. You need to be able to authenticate to those hosts without prompts, for example with public key authentication or Kerberos.

List one hostname or IP address per line. Use dotted-decimal IPv4 addresses and write IPv6 addresses without brackets, with an optional zone ID like `fe80::1%eth0`. Set per-host ports in `~/.ssh/config`.

The login name defaults to your local username. Use `-u` or `--user` to specify a different login name.

## Parallel SSH command execution

Executing the same command in parallel saves time when you work with hundreds of hosts. The output of both STDOUT and STDERR, as well as the exit code from each host are displayed in a convenient way on the console.

`mpssh.py` exits with status `0` when all hosts succeed and `1` if any host fails. With `--ignexit`, only SSH failures affect the overall exit status. Ordinary remote command failures still count in the summary, and their per-host exit codes are suppressed.

You can see a sample output at the following page: [Sample-output-of-"mpssh.py"](https://github.com/famzah/mpssh-py/wiki/Sample-output-of-%22mpssh.py%22)

`mpssh.py` executes the standard "ssh" binary from the OpenSSH package. You can control the settings (username, port, hostname) for each host by creating an entry in the "~/.ssh/config" file, as explained by the man page of "ssh_config(5)". You can also define global SSH connect settings in this config file like Connection timeout value, allowed SSH protocol, etc. Alternatively you can specify them as a command-line argument too.

## Parallel file transfers

Use `push` to send files to the hosts or `pull` to fetch files from them. Both require `rsync` on the local and remote machines. Run `mpssh.py push --help` or `mpssh.py pull --help` for transfer usage.

```sh
./mpssh.py -f hosts.txt -u deploy push -av -- ./local/{a,b} /remote/
./mpssh.py -f hosts.txt -u deploy pull -av -- /remote/{a,b} ./backup/
```

Put `mpssh.py` options before the `push` or `pull` subcommand and `rsync` options after it. Use exactly one standalone `--` before the sources and destination, even when supplying zero `rsync` options. `mpssh.py` uses `rsync`'s transfer defaults.

The default transport is `ssh -o BatchMode=yes`, which disables SSH prompts. `mpssh.py` sets it through the `rsync` subprocess's `RSYNC_RSH` environment variable. An existing `RSYNC_RSH` takes precedence over the default. Place `rsync`'s `-e` or `--rsh` after `push` or `pull` to override both. Use `~/.ssh/config` for host-specific SSH settings.

If a source or destination contains a colon before its first slash, prefix it with `./` (for example, `./report:2026`) or use an absolute path. `mpssh.py` rejects the ambiguous form because `rsync` can interpret it as a host or daemon address.

Push uses the same remote destination on every host. Pull uses a separate `<destination>/<host>/` directory per host. Create the base directory before pulling.

`mpssh.py` exits with status `1` if any transfer fails. `--ignexit` suppresses per-host `rsync` exit codes and ignores them in the overall status. Launch errors and signal termination still cause failure.

## Preview commands

Use `--dry-run` to print the generated command for each host. For transfers, place `--dry-run` before `push` or `pull` to preview the commands locally. Place it after `push` or `pull` to preview the transfer with `rsync`.

```sh
./mpssh.py -f hosts.txt --dry-run 'uptime'
./mpssh.py -f hosts.txt --dry-run pull -av -- /remote/a ./backup/
./mpssh.py -f hosts.txt pull -av --dry-run -- /remote/a ./backup/
```

## About `mpssh.py`

`mpssh.py` is a Python fork of the "[mpssh](https://github.com/ndenev/mpssh)" project, originally written in C. The motivation to rewrite it in Python is based on several factors:

1. Python is easier to maintain and practically not so slow when working with thousands of hosts.
1. Python is very portable across UNIX platforms.
1. Unit tests help catch regressions.

Review the [Wiki pages](https://github.com/famzah/mpssh-py/wiki) for more info.
