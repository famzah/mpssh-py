`mpssh.py` executes an SSH command simultaneously on many hosts. You can also use it to securely transfer files to or from many hosts in parallel using `rsync` over SSH. You need to be able to authenticate to those hosts without prompts, for example with public key authentication or Kerberos.

List one hostname or IP address per line. Use dotted-decimal IPv4 addresses and write IPv6 addresses without brackets, with an optional zone ID like `fe80::1%eth0`. Configure per-host settings such as `User` and `Port` in `~/.ssh/config`.

Use `-p` to limit how many hosts are processed at once. The default is 100.

## Parallel SSH command execution

Executing the same command in parallel saves time when you work with hundreds of hosts. The output of both STDOUT and STDERR, as well as the exit code from each host are displayed in a convenient way on the console.

`mpssh.py` exits with status `0` when all hosts succeed and `1` if any host fails. Use `--ignexit` to ignore remote command failures in the overall exit status.

You can see a sample output at the following page: [Sample-output-of-"mpssh.py"](https://github.com/famzah/mpssh-py/wiki/Sample-output-of-%22mpssh.py%22)

In SSH command mode, `mpssh.py` executes the standard `ssh` binary by default. It always passes `-o BatchMode=yes` first. Use `-O` to append an SSH option for a single run, for example `-O 'o ConnectTimeout=5'`. Configure host aliases and connection settings in `~/.ssh/config`.

## Parallel file transfers

Use `push` to send files to the hosts or `pull` to fetch files from them. Both require `rsync` on the local and remote machines. Run `mpssh.py push --help` or `mpssh.py pull --help` for transfer usage.

```sh
./mpssh.py -f hosts.txt -u deploy push -av -- ./local/{a,b} /remote/
./mpssh.py -f hosts.txt -u deploy pull -av -- /remote/{a,b} ./backup/
```

Put `mpssh.py` options before the `push` or `pull` subcommand and `rsync` options after it. Use exactly one standalone `--` before the sources and destination, even when supplying zero `rsync` options.

The default transport is `ssh -o BatchMode=yes`, which disables SSH prompts. `mpssh.py` sets it through the `rsync` subprocess's `RSYNC_RSH` environment variable. An existing `RSYNC_RSH` takes precedence over the default. Place `rsync`'s `-e` or `--rsh` after `push` or `pull` to override both. Use `~/.ssh/config` for host-specific SSH settings.

If a source or destination contains a colon before its first slash, prefix it with `./` (for example, `./report:2026`) or use an absolute path. `mpssh.py` rejects the ambiguous form because `rsync` can interpret it as a host or daemon address.

Push uses the same remote destination on every host. Pull uses a separate `<destination>/<host>/` directory per host. Create the base directory before pulling.

`mpssh.py` exits with status `1` if any transfer fails. Use `--ignexit` to ignore nonzero `rsync` exit codes in the overall exit status.

## Running the tests

Run the two local regression suites from the repository root. Both run without network connections.

```sh
bash tests/ssh-test.sh
bash tests/rsync-test.sh
```

- `ssh-test.sh` uses a fake SSH executable that runs each command in local Bash. It checks stdout and stderr formatting and ordering, partial lines, large output, exit codes, signals, and output from parallel hosts.
- `rsync-test.sh` uses a fake `rsync` to check push and pull arguments, transport options, dry runs, and error handling. It also checks CLI input validation. When `rsync` is installed, it pushes and pulls real files between temporary directories using a local shell in place of SSH.

`mpssh.py` normally uses Python's default multiprocessing start method. With `MPSSH_START_METHOD` unset, each local suite tests every available method. To run a suite with just one, set the variable to a supported lowercase name (`fork`, `spawn`, or `forkserver`), for example `MPSSH_START_METHOD=spawn bash tests/ssh-test.sh`.

### Tests with real SSH connections

With rootless Podman on Linux, run the disposable SSH and rsync testbed from the repository root:

```sh
bash tests/podman-test.sh
```

The script builds one image and starts a runner and nine SSH servers in a pod with a private loopback network. Each server has its own writable home. The runner mounts the checkout read-only, generates a temporary client key, and collects each server's fresh public host key through Podman before connecting with strict host-key checking. The connection-failure tests use a closed port and a pod-local firewall rule. The rsync test pushes a file to the same path on every server, marks each copy with its host alias, and checks the contents pulled from each server.

The first run needs network access to fetch images and install packages. The script removes its pod on completion, failure, or Ctrl-C. If it is forcibly killed, use the `podman pod rm -f` command it prints at startup. Podman keeps the built image for subsequent runs.

#### Using your own SSH servers

`tests/unit-test.sh` starts with local stand-ins for SSH, then opens real SSH connections. `ssh-test.sh` covers many of the same formatting and exit-status cases. The unit script also checks verbose SSH option reporting, rejected logins, refused connections, connection timeouts, and what SSH reports when a remote command hits its CPU limit.

In `~/.ssh/config`, map the aliases from [tests/testhosts.txt](tests/testhosts.txt) to test hosts where your SSH user can log in without prompts. Configure the two aliases from [tests/failhosts.txt](tests/failhosts.txt) so one refuses the connection and the other times out. Run the commands below with your SSH login name in place of `login-username`. The setup script creates or removes `mpssh-ok.flag` in the remote user's home directory on each test host.

```sh
cd tests
bash init-hosts.sh login-username
bash unit-test.sh login-username
```

Fixture mismatches print a diff and fail the suite. To include real transfers, install rsync on the runner and servers and add `--rsync` after the login name. Each alias needs an independent writable home for this test. After a successful pull, the test removes its temporary file from each host before comparing the local copies.

## About `mpssh.py`

`mpssh.py` is a Python fork of the original C project, [mpssh](https://github.com/ndenev/mpssh).

For more information, see the [project wiki](https://github.com/famzah/mpssh-py/wiki).
