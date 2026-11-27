`mpssh.py` executes an SSH command simultaneously on many hosts. With `mprsync.py`, you can also securely transfer files to or from many hosts in parallel using rsync over SSH. Both commands read the list of hosts from a file. You need to be able to authenticate to those hosts without prompts, for example with public key authentication or Kerberos.

## Parallel SSH command execution

Executing the same command in parallel saves time when you work with hundreds of hosts. The output of both STDOUT and STDERR, as well as the exit code from each host are displayed in a convenient way on the console.

`mpssh.py` exits with status `0` when all hosts succeed and `1` if any host fails. With `--ignexit`, only SSH failures affect the overall exit status. Ordinary remote command failures still count in the summary, and their per-host exit codes are suppressed.

You can see a sample output at the following page: [Sample-output-of-"mpssh.py"](https://github.com/famzah/mpssh-py/wiki/Sample-output-of-%22mpssh.py%22)

`mpssh.py` executes the standard "ssh" binary from the OpenSSH package. You can control the settings (username, port, hostname) for each host by creating an entry in the "~/.ssh/config" file, as explained by the man page of "ssh_config(5)". You can also define global SSH connect settings in this config file like Connection timeout value, allowed SSH protocol, etc. Alternatively you can specify them as a command-line argument too.

The behavior of `mpssh.py` can be altered by various command-line options.

## Parallel file transfers

`mprsync.py` transfers files to or from the hosts in the same kind of host list. It requires rsync on the local and remote machines. In the repository, `mprsync.py` is a symlink to `mpssh.py`. For a standalone installation, save the script as `mpssh.py` or `mpssh` for SSH, or as `mprsync.py` or `mprsync` for rsync.

```sh
./mprsync.py -f hosts.txt -u deploy push -av -- ./local/{a,b} /remote/
./mprsync.py -f hosts.txt -u deploy pull -av -- /remote/{a,b} ./backup/
```

Put the shared options before `push` or `pull` and any native rsync options after it. Use exactly one standalone `--` before the sources and destination, even when supplying zero rsync options. `mprsync.py` uses rsync's transfer defaults.

The default transport is `ssh -o BatchMode=yes`, which disables SSH prompts. `mprsync.py` sets it through the rsync subprocess's `RSYNC_RSH` environment variable. An existing `RSYNC_RSH` takes precedence over the default, and rsync's `-e` or `--rsh` takes precedence over both. Use `~/.ssh/config` for host-specific SSH settings. The `--sshbin` and `--sshopt` options belong to `mpssh.py`.

If a source or destination contains a colon before its first slash, prefix it with `./` (for example, `./report:2026`) or use an absolute path. `mprsync.py` rejects the ambiguous form because rsync can interpret it as a host or daemon address.

Push uses the same remote destination on every host. Pull uses a separate `<destination>/<host>/` directory per host. Create the base directory before pulling, or pass rsync's `--mkpath` on versions that support it.

`mprsync.py` exits with status `1` if any transfer fails. `--ignexit` suppresses per-host rsync exit codes and ignores them in the overall status. Launch errors and signal termination still cause failure.

## Preview commands

Both commands support `--dry-run` to print the generated command for each host. For `mprsync.py`, place it before the direction to preview commands locally, including the `RSYNC_RSH` assignment when the default is supplied. Place it after the direction to pass it to rsync for a transfer preview.

```sh
./mpssh.py -f hosts.txt --dry-run 'uptime'
./mprsync.py -f hosts.txt --dry-run pull -av -- /remote/a ./backup/
./mprsync.py -f hosts.txt pull -av --dry-run -- /remote/a ./backup/
```

## About `mpssh.py`

`mpssh.py` is a Python fork of the "[mpssh](https://github.com/ndenev/mpssh)" project, originally written in C. The motivation to rewrite it in Python is based on several factors:

1. New versions of `mpssh.py` will be fully backward-compatible and new features will be available only by enabling them with a command-line argument.
1. Python is easier to maintain and practically not so slow when working with hundreds of hosts.
1. Python is very portable across UNIX platforms.
1. Unit tests make sure that backward-compatibility is kept and hopefully reduce bugs too.

Review the [Wiki pages](https://github.com/famzah/mpssh-py/wiki) for more info.
