#!/usr/bin/python3 -u
# NOTE: (-u) Force unbuffered STD(IN/OUT/ERR) streams

#
# This project is hosted at: https://github.com/famzah/mpssh-py
# Please review the license and other info there.
#

prog_version = '1.2'

import os
import sys
import time
import datetime
import select
import signal
import argparse
import re
import shlex
import socket
import ipaddress

from functools import partial
from subprocess import Popen, PIPE, DEVNULL
from multiprocessing import Process, Queue, Lock
import multiprocessing.sharedctypes

RSYNC_DIRECTIONS = ('push', 'pull')
DEFAULT_RSYNC_RSH = 'ssh -o BatchMode=yes'
SSH_FALLBACK_BIN = '/usr/bin/ssh'
DEFAULT_SSH_OPTION = '-o BatchMode=yes'
USERNAME_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9._-]*')
HOSTNAME_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9._-]*')
IPV6_ZONE_ID_RE = re.compile(r'[A-Za-z0-9._-]+')

class HelpFormatter(argparse.ArgumentDefaultsHelpFormatter, argparse.RawDescriptionHelpFormatter):
	pass

def parse_username(username):
	if not USERNAME_RE.fullmatch(username):
		raise argparse.ArgumentTypeError(
			f'invalid username {username!r}. Use ASCII letters, digits, ".", "_" or "-", '
			'starting with a letter, digit or "_".'
		)
	return username

def parse_positive_int(value):
	try:
		number = int(value)
	except ValueError as e:
		raise argparse.ArgumentTypeError(f'invalid int value: {value!r}') from e
	if number <= 0:
		raise argparse.ArgumentTypeError('must be a positive integer')
	return number

def argument_parser(*, ssh_options=True, require_host_file=True):
	#
	# NOTE: If you change anything here, update the UsageHelp Wiki page.
	#

	parser = argparse.ArgumentParser(formatter_class=HelpFormatter, add_help=False)
	rsync_usage = '%(prog)s -f FILE [options] {push,pull} [rsync options] -- SOURCE [SOURCE ...] DESTINATION'
	ssh_epilog = (
		'=== SSH mode ===\n\n'
		'  Run a command over SSH on each host:\n\n'
		"    %(prog)s -f hosts.txt 'uname -a'\n\n"
		'  Supplying "push" or "pull" as COMMAND enables rsync mode.\n\n'
	)
	rsync_epilog = (
		'=== rsync mode ===\n\n'
		'  Put %(prog)s options before push or pull and rsync options after it.\n'
		'  Use exactly one -- before the transfer paths.\n\n'
		'  Before push or pull, --dry-run prints commands without connecting.\n'
		"  After push or pull, --dry-run connects to hosts for rsync's preview.\n\n"
		f'  When RSYNC_RSH is unset, %(prog)s sets it to {quote_command_argument(DEFAULT_RSYNC_RSH)}.\n'
		"  rsync's -e or --rsh after push or pull overrides it.\n\n"
		'  Push a local directory to each host:\n\n'
		'    %(prog)s -f hosts.txt push -av -- ./local/ /remote/\n\n'
		'  Quoting matters when pulling. Quote wildcards (*, ?, [...]) so they expand\n'
		'  on each REMOTE host, not against your local files:\n\n'
		"    %(prog)s -f hosts.txt pull -av -- '/etc/passwd*' ./backup/\n\n"
		'  Unquoted braces are fine. Bash expands them into separate paths without\n'
		'  checking local files:\n\n'
		'    %(prog)s -f hosts.txt pull -av -- /etc/{passwd,passwd-} ./backup/'
	)
	if ssh_options:
		parser.description = 'Runs SSH commands and rsync file transfers on many hosts in parallel.'
		parser.usage = '%(prog)s -f FILE [options] COMMAND\n       ' + rsync_usage
		parser.epilog = ssh_epilog + rsync_epilog
	else:
		parser.description = 'Runs rsync file transfers over SSH on many hosts in parallel.'
		parser.usage = rsync_usage
		parser.epilog = rsync_epilog
	# The positional arguments are parsed outside argparse in rsync mode, so
	# describe both modes as text and hide the real positional arguments.
	if ssh_options:
		parser.add_argument_group('SSH mode arguments', description=(
			'COMMAND               SSH command to mass-execute on each host'
		))
	parser.add_argument_group('rsync mode arguments', description=(
		'push SOURCE [SOURCE ...] DESTINATION\n'
		'                      copy local SOURCE to DESTINATION on each host\n'
		'pull SOURCE [SOURCE ...] DESTINATION\n'
		'                      copy SOURCE from each host to local DESTINATION/<host>/'
	))
	common_group = parser.add_argument_group('SSH and rsync mode options' if ssh_options else 'options')
	common_group.add_argument('-h', '--help', action='help', help='show this help message and exit')
	common_group.add_argument('-f', '--file', help='name of the file with the list of hosts',
		default=argparse.SUPPRESS, required=require_host_file, type=str)
	common_group.add_argument('-u', '--user',
		help='SSH login name. If omitted, SSH uses the configured User or falls back to the current local user.',
		default=argparse.SUPPRESS, type=parse_username)
	common_group.add_argument('-p', '--procs', help='number of parallel SSH or rsync processes',
		default=100, required=False, type=parse_positive_int, metavar='NPROC')
	common_group.add_argument('-H', '--noheader', help='do not show the header and summary',
		action='store_true', required=False)
	common_group.add_argument('-l', '--maxlen', help='wrap remote output lines at this length',
		default=80, required=False, type=parse_positive_int, metavar='CHARS')
	#common_group.add_argument('-o', '--outdir', help='save the remote output in this directory',
	#	default=None, required=False, type=str)
	common_group.add_argument('-d', '--delay', help='delay between each SSH or rsync fork',
		default=50, required=False, type=int, metavar='MSEC')
	common_group.add_argument('-e', '--zeroexit', help='print zero exit codes too',
		action='store_true', required=False)
	common_group.add_argument('-E', '--ignexit', help='ignore non-zero remote command or rsync exit codes',
		action='store_true', required=False)
	common_group.add_argument('-b', '--badchars-ok', help='print non-printable chars',
		action='store_true', required=False)
	common_group.add_argument('-B', '--silent-badchars', help='do not warn about skipped non-printable chars',
		action='store_true', required=False)
	common_group.add_argument('-v', '--verbose', help='be more verbose',
		action='store_true', required=False)
	common_group.add_argument('-D', '--debug', help='show debug traces',
		action='store_true', required=False)
	common_group.add_argument('--dry-run', help='print the command for each host without executing it',
		action='store_true')
	common_group.add_argument('-V', '--version', action='version', version='MPSSH.py %s' % prog_version)
	if ssh_options:
		ssh_group = parser.add_argument_group('SSH mode options')
		ssh_group.add_argument('-S', '--sshbin',
			help=f'SSH binary path. Uses ssh on PATH, falling back to {SSH_FALLBACK_BIN}.',
			default=argparse.SUPPRESS, type=str)
		ssh_group.add_argument('-O', '--sshopt',
			help='Add an SSH option without its leading dash. Repeat as needed. '
				f'Always passes {DEFAULT_SSH_OPTION} first.',
			default=argparse.SUPPRESS, type=str, action='append')
	return parser

def usage_and_parse_argv():
	argv = sys.argv[1:]
	# Find the command position using the same options as the SSH parser. Leave
	# everything after it alone, since native rsync flags can use those names too.
	probe = argument_parser(require_host_file=False)
	probe.add_argument('command_line', nargs=argparse.REMAINDER, metavar='COMMAND',
		help=argparse.SUPPRESS)
	prefix, _ = probe.parse_known_args(argv)
	command_escaped = prefix.command_line[:1] == ['--']
	command_line = prefix.command_line[1:] if command_escaped else prefix.command_line
	is_transfer = bool(command_line) and command_line[0] in RSYNC_DIRECTIONS
	parser = argument_parser(ssh_options=not is_transfer)
	if not is_transfer:
		parser.add_argument('command', metavar='COMMAND', help=argparse.SUPPRESS)
		args = parser.parse_args(argv)
		if not hasattr(args, 'sshbin'):
			args.sshbin = which('ssh', SSH_FALLBACK_BIN)
		args.sshopt = [DEFAULT_SSH_OPTION] + ['-%s' % option for option in getattr(args, 'sshopt', [])]
		return 'SSH', args

	if command_escaped:
		parser.error('put push or pull before --, followed by at least one source and a destination')
	for option, dest in (('-S/--sshbin', 'sshbin'), ('-O/--sshopt', 'sshopt')):
		if hasattr(prefix, dest):
			parser.error(f'{option} is only available for SSH commands. '
				"For transfers, use rsync's -e/--rsh after push or pull.")
	parser.add_argument('direction', choices=RSYNC_DIRECTIONS, help=argparse.SUPPRESS)
	parser.add_argument('rsync_options', nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
	# A standalone help flag shows mpssh usage. Transfer options stay with rsync.
	if command_line[1:] in (['-h'], ['--help']):
		parser.print_help()
		parser.exit()
	separator = argv.index('--') if '--' in argv else len(argv)
	args = parser.parse_args(argv[:separator])
	paths = argv[separator + 1:]
	if separator == len(argv) or '--' in paths:
		parser.error('expected exactly one -- before the source and destination paths')
	if len(paths) < 2 or '' in paths:
		parser.error('provide at least one source and a destination after --')
	for path in paths:
		if ':' in path.partition('/')[0]:
			parser.error(f'rsync may interpret {path!r} as a host or daemon address. '
				f'Use {"./" + path!r} or an absolute path')
	args.sources, args.destination = paths[:-1], paths[-1]
	return 'rsync', args

def debug(enabled, sysname, message, pid=None):
	if not enabled:
		return
	if pid is None:
		pid=os.getpid()
	now = datetime.datetime.now()
	dts = "%04d-%02d-%02d %02d:%02d:%02d.%03d" % (
		now.year, now.month, now.day, now.hour, now.minute, now.second, now.microsecond/float(1000)
	)
	print("%s [%s %5d] %s" % (dts, sysname, pid, message))
	sys.stdout.flush() # or else messages get messed up when printing by multiple threads simultaneously

# http://stackoverflow.com/questions/377017/test-if-executable-exists-in-python/377028#377028
def which(program, default_path = None):
	def is_exe(fpath):
		return os.path.isfile(fpath) and os.access(fpath, os.X_OK)

	fpath, fname = os.path.split(program)
	if fpath:
		if is_exe(program):
			return program
	else:
		for path in os.environ["PATH"].split(os.pathsep):
			path = path.strip('"')
			exe_file = os.path.join(path, program)
			if is_exe(exe_file):
				return exe_file

	return default_path

# http://stackoverflow.com/questions/375427/non-blocking-read-on-a-subprocess-pipe-in-python
def read_nb(poller): # XXX: Works only on UNIX (http://docs.python.org/2/library/select.html)
	retVal = b''
	while True:
		ready_fds = poller.poll(200)
		if len(ready_fds) == 0:
			break # no data
		if len(ready_fds) != 1:
			raise Exception(f'Sanity check failed: Valid FD list is != 1')

		pipe = ready_fds[0][0]
		ch = os.read(pipe, 1024)
		if ch == b'':
			break # we got EOF
		retVal += ch
	return retVal

def get_separator(t):
	separators = {
		'OUT': ["->", "\033[1;32m->\033[0;39m"],
		'ERR': ["=>", "\033[1;31m=>\033[0;39m"],
		'ECO': ["=:", "\033[1;32m=:\033[0;39m"], # exit code OK (ECO)
		'ECE': ["=:", "\033[1;31m=:\033[0;39m"], # exit code error (ECE)
	}
	color = 0
	if os.isatty(sys.stdout.fileno()):
		color = 1
	return separators[t][color]

def split_len(seq, length):
	if len(seq) == 0:
		return [''] # or else we skip empty lines
	return [seq[i:i+length] for i in range(0, len(seq), length)]

def sanitize_terminal_output(s, badchars_ok):
    orig_len = len(s)
    if not badchars_ok:
	    s = re.sub(br'[\x00-\x08\x0A-\x0D\x0E-\x1F\x7F]', b'', s)
    new_len = len(s)

    removed_chars_cnt = orig_len - new_len
    if removed_chars_cnt < 0:
        raise Exception(f'Sanity check failed: removed_chars_cnt is negative ({removed_chars_cnt})')

    return s, removed_chars_cnt

def print_host_output(max_host_len, host, separator, text, *, print_lock, maxlen, badchars_ok, wrap=True):
	bad_chars_cnt = 0

	with print_lock:
		for line in text.splitlines():
			for short_line in (split_len(line, maxlen) if wrap else [line]):
				if isinstance(short_line, bytes): # untrusted text coming from the remote hosts
				    short_line, removed_chars_cnt = sanitize_terminal_output(short_line, badchars_ok)
				    bad_chars_cnt += removed_chars_cnt
				    del removed_chars_cnt

				print("%-*s %s " % (max_host_len, host, separator), end='')

				if isinstance(short_line, bytes):
				    sys.stdout.flush() # keep the prefix ahead of the bytes under buffered Python
				    sys.stdout.buffer.write(short_line) # let the terminal handle bad encoding...
				else:
				    sys.stdout.write(short_line)

				sys.stdout.write('\n')
		sys.stdout.flush()

	return bad_chars_cnt

def sleep_sigsafe(t): # a sleep() safe to signal interruption; if we got interrupted and slept less, we'll sleep again
	want_t = time.time() + float(t)
	while True:
		diff = want_t - time.time()
		if diff <= 0.0:
			break
		time.sleep(diff)

def ssh_target(host, settings):
	return '%s@%s' % (settings.user, host) if hasattr(settings, 'user') else host

def ssh_command(host, settings):
	return [settings.sshbin, *settings.sshopt, ssh_target(host, settings), settings.command]

def parse_ip_address(host):
	try:
		return ipaddress.ip_address(host)
	except ValueError:
		return None

# Returns True if the C library would parse the host as an IPv4 address (no DNS lookup is made),
# including non-canonical forms like "1.2.3", "010.1.1.1" (octal) or "0x7f.0.0.1" (hex).
def is_libc_ipv4_address(host):
	try:
		socket.inet_aton(host)
		return True
	except OSError:
		return False

# Returns True if the host is a valid IPv4/IPv6 address or a hostname of safe characters,
# so that it can be passed to ssh/rsync unchanged and used as a pull destination directory name.
def is_valid_host(host):
	address = parse_ip_address(host)
	if address is not None:
		if address.version == 4:
			# Python < 3.9.5 accepts "010.1.1.1" as decimal, but the resolver reads it as octal
			return str(address) == host
		elif address.scope_id is None:
			return True # IPv6 without a zone ID
		else:
			# ipaddress accepts almost anything in the zone ID, like "fe80::1%a]:2222".
			# The zone ID ends up in the rsync pull destination pathname too.
			return bool(IPV6_ZONE_ID_RE.fullmatch(address.scope_id))
	else:
		# Hostnames are used as file-system pathnames for the rsync pull destination directories.
		# Consider this carefully before making the regex less strict.
		if not HOSTNAME_RE.fullmatch(host):
			return False
		elif is_libc_ipv4_address(host):
			return False # the resolver would read it as a non-canonical IPv4 address, like "1.2.3" or "0x7f.1"
		else:
			return True

def rsync_command(host, settings):
	address = parse_ip_address(host)
	if address is not None and address.version == 6:
		remote_host = '[%s]' % host # rsync needs brackets to distinguish IPv6 colons from the path separator
	else:
		remote_host = host
	remote = ssh_target(remote_host, settings) + ':'
	if settings.direction == 'push':
		sources = settings.sources
		destination = remote + settings.destination
	else:
		sources = [remote + source for source in settings.sources]
		destination = os.path.join(settings.destination, host, '')
	return ['rsync', *settings.rsync_options, '--', *sources, destination]

def quote_command_argument(arg):
	if arg.isprintable():
		return shlex.quote(arg)
	# Octal escapes keep control characters out of the output and preserve the
	# original argument bytes when the displayed command is pasted into Bash.
	escaped = ''.join(
		chr(byte) if 32 <= byte < 127 and byte not in b"'\\" else '\\%03o' % byte
		for byte in os.fsencode(arg)
	)
	return "$'%s'" % escaped

def format_command(cmd):
	return ' '.join(quote_command_argument(arg) for arg in cmd)

def worker(input, max_host_len, counter_lock, processed_hosts, zero_ec_hosts, nonzero_ec_hosts,
		failed_process_hosts, got_sigint, build_command, program, settings, print_lock):
	# http://stackoverflow.com/questions/1112343/how-do-i-capture-sigint-in-python
	def signal_handler(signal, frame):
		for i in range(10): # wait a bit for the parent to update the flag
			if got_sigint.value:
				break
			sleep_sigsafe(0.1)
		if not got_sigint.value: # did the parent got SIGINT too? if not -> bail out verbosely
			sys.stderr.write("\nERROR: Child: Terminated by CTRL+C!\n\n")
		sys.exit(1) # by default: exit silently => it won't be nice to see hundreds of errors by every worker
	signal.signal(signal.SIGINT, signal_handler)

	command_env = None
	if program == 'rsync' and 'RSYNC_RSH' not in os.environ:
		command_env = dict(os.environ, RSYNC_RSH=DEFAULT_RSYNC_RSH)
	print_output = partial(print_host_output, max_host_len,
		print_lock=print_lock, maxlen=settings.maxlen, badchars_ok=settings.badchars_ok)

	for host in iter(input.get, '*STOP*'):
		debug(settings.debug, 'worker', 'Begin processing (host: %s)' % host)
		with counter_lock:
			processed_hosts.value += 1
		sleep_sigsafe(float(settings.delay)/float(1000))

		cmd = build_command(host, settings)
		if settings.dry_run:
			# Not wrapped at --maxlen, so that the command can be copied and pasted
			print_output(host, get_separator('OUT'), format_command(cmd), wrap=False)
			with counter_lock:
				zero_ec_hosts.value += 1
			continue

		# http://docs.python.org/2/library/subprocess.html
		try:
			p = Popen(
				cmd,
				bufsize=0, executable=None,
				stdin=DEVNULL, stdout=PIPE, stderr=PIPE,
				preexec_fn=None, close_fds=False,
				shell=False,
				cwd=None, env=command_env,
				universal_newlines=False, startupinfo=None, creationflags=0
			)
		except OSError as e: # http://docs.python.org/2/tutorial/errors.html
			with counter_lock:
				failed_process_hosts.value += 1
			print_output(host, get_separator('ECE'),
				'exec(%s) error(%d): %s' % (cmd[0], e.errno, e.strerror)
			)
			continue
		debug(settings.debug, 'worker', 'Forked PID %d' % p.pid)

		poller_stdout = select.poll()
		poller_stdout.register(p.stdout, select.POLLIN)
		poller_stderr = select.poll()
		poller_stderr.register(p.stderr, select.POLLIN)

		while True:
			p.poll() # check if child exited and set "returncode"
			for t in ['OUT', 'ERR']:
				if t == 'OUT':
					poller = poller_stdout
				elif t == 'ERR':
					poller = poller_stderr
				else:
					raise Exception('Bad type: %s' % t)
				s = read_nb(poller)
				if not len(s):
					continue
				bad_chars_cnt = print_output(host, get_separator(t), s)
				if bad_chars_cnt:
					if not settings.silent_badchars:
						print_output(host, get_separator('ECE'),
							'%s non-printable characters were ignored' % (bad_chars_cnt)
						)

			if p.returncode is None: # child is still working
				# in theory, we should have slept enough in read_nb()'s select()
				# but in practice select() immediately returns if we have EOF
				sleep_sigsafe(0.2)
				continue

			if (p.returncode != 0):
				if p.returncode > 0:
					do_print = False
					more_info = ''
					if program == 'SSH' and p.returncode == 255: # SSH uses 255 for transport failures
						with counter_lock:
							failed_process_hosts.value += 1
						do_print = True # this is always printed
						more_info = ' (possible SSH failure)'
					else:
						with counter_lock:
							nonzero_ec_hosts.value += 1
						if not settings.ignexit:
							do_print = True
					if do_print:
						print_output(host, get_separator('ECE'),
							'%s exit code %d%s' % (program, p.returncode, more_info)
						)
				else: # killed
					with counter_lock:
						failed_process_hosts.value += 1

					# these errors are always displayed
					print_output(host, get_separator('ECE'),
						'%s killed with signal %d' % (program, -p.returncode)
					)
			else: # p.returncode == 0
				with counter_lock:
					zero_ec_hosts.value += 1
				if settings.zeroexit:
					print_output(host, get_separator('ECO'),
						'%s exit code %d' % (program, p.returncode)
					)
			debug(settings.debug, 'worker', 'Exit child (return code: %d)' % p.returncode)
			break

		debug(settings.debug, 'worker', 'End processing')
	debug(settings.debug, 'worker', 'Exit; nothing more to process in queue')
# end: def worker()

def main():
	program, settings = usage_and_parse_argv()
	build_command = ssh_command if program == 'SSH' else rsync_command

	parsed_hosts = []
	try:
		with open(settings.file) as host_file:
			for line in host_file:
				host = line.strip()
				if not len(host) or host[0] == '#':
					continue # skip empty lines and comments
				if not is_valid_host(host):
					sys.exit(
						f'ERROR: Invalid host {host!r} in {settings.file!r}. Expected an IPv4 or IPv6 address, '
						'or a hostname of letters, digits, ".", "_" and "-". '
						'Use a "~/.ssh/config" alias to set a port or a username.'
					)
				parsed_hosts.append(host)
	except OSError as e:
		sys.exit(f'ERROR: Cannot read host file {settings.file!r}: {e.strerror}')

	# http://docs.python.org/2/library/multiprocessing.html#multiprocessing.Process
	host_queue = Queue()
	max_host_len = 0
	host_count = 0
	for host in parsed_hosts:
		if len(host) > max_host_len:
			max_host_len = len(host)
		host_queue.put(host)
		host_count += 1

	if settings.procs > host_count: # don't spawn more than we need, even if we're allowed to
		settings.procs = host_count

	#if settings.outdir is not None:
	#	if not os.access(settings.outdir, os.F_OK): # if dir not exists
	#		os.mkdir(settings.outdir)

	if not settings.noheader:
		if program == 'SSH':
			print('MPSSH.py - Mass parallel SSH in Python (Version %s)' % prog_version)
		else:
			print('MPSSH.py - Mass parallel rsync in Python (Version %s)' % prog_version)
		print('(c) 2013 Ivan Zahariev <famzah>')
		print()
		print('  [*] read (%d) hosts from the list' % host_count) # Queue.qsize() returns the approximate size
		if program == 'SSH':
			message = '  [*] executing "%s"' % settings.command
			if hasattr(settings, 'user'):
				message += ' as user "%s"' % settings.user
			print(message)
			if settings.verbose:
				print('  [*] SSH binary : %s' % (settings.sshbin))
				print('  [*] SSH options: %s' % (settings.sshopt))
		else:
			print('  [*] executing: %s' % format_command(rsync_command('<host>', settings)))
			if settings.verbose:
				rsync_rsh = os.environ.get('RSYNC_RSH', DEFAULT_RSYNC_RSH)
				print('  [*] RSYNC_RSH: %s' % (quote_command_argument(rsync_rsh) if rsync_rsh else '(empty)'))
		print('  [*] spawning %d parallel %s sessions' % (settings.procs, program))
	if not settings.noheader:
		print()

	# http://stackoverflow.com/questions/1233222/python-multiprocessing-easy-way-to-implement-a-simple-counter
	counter_lock = Lock()
	print_lock = Lock()

	# shared memory variables
	processed_hosts = multiprocessing.sharedctypes.Value('i', 0)
	zero_ec_hosts = multiprocessing.sharedctypes.Value('i', 0)
	nonzero_ec_hosts = multiprocessing.sharedctypes.Value('i', 0)
	failed_process_hosts = multiprocessing.sharedctypes.Value('i', 0)
	got_sigint = multiprocessing.sharedctypes.Value('i', 0)

	def signal_handler(signal, frame):
		got_sigint.value = 1
		sys.stderr.write("\nERROR: Terminated by CTRL+C! Cleaning up, wait a few seconds.\n\n")
		sleep_sigsafe(3) # wait a bit for the children to terminate too
		sys.exit(1)
	signal.signal(signal.SIGINT, signal_handler)

	procs_list = []
	for i in range(settings.procs):
		sleep_sigsafe(float(settings.delay)/float(1000))
		host_queue.put('*STOP*') # enqueue a marker which terminates the child at the end
		p = Process(target=worker, args=(
			host_queue, max_host_len, counter_lock, processed_hosts,
			zero_ec_hosts, nonzero_ec_hosts, failed_process_hosts, got_sigint, build_command, program,
			settings, print_lock
		))
		p.start()
		procs_list.append(p)
		debug(settings.debug, 'main', 'Forked PID %d' % p.pid)
		if processed_hosts.value == host_count:
			# while we manage to fork() enough workers
			# the already born workers did the whole job,
			# so exit immediately
			break
	
	while len(procs_list): # reap workers
		for p in procs_list:
			if p.exitcode is None: # child is still alive
				continue
			p.join()
			procs_list.remove(p)
		sleep_sigsafe(0.2)

	if not settings.noheader:
		print()
		print('  Done. %d hosts processed (ok/non-ok/%s-failed = %d/%d/%d).' % (
			processed_hosts.value, program.lower(), zero_ec_hosts.value, nonzero_ec_hosts.value,
			failed_process_hosts.value))

	# some paranoid sanity checks follow
	if processed_hosts.value != host_count:
		raise Exception(
			'ERROR: Sanity check failed. Processed hosts = %s but host count = %s' %
			(processed_hosts.value, host_count)
		)

	if (zero_ec_hosts.value + nonzero_ec_hosts.value + failed_process_hosts.value) != host_count:
		raise Exception('ERROR: Sanity check failed. Count sum of hosts info doesn\'t equal host count')

	if failed_process_hosts.value or (nonzero_ec_hosts.value and not settings.ignexit):
		sys.exit(1)

if __name__ == '__main__':
	start_method = os.environ.get('MPSSH_START_METHOD')
	if start_method is not None:
		available_methods = multiprocessing.get_all_start_methods()
		if start_method not in available_methods:
			sys.exit(f'ERROR: Invalid MPSSH_START_METHOD {start_method!r}. '
				f'Choose one of {", ".join(available_methods)}.')
		multiprocessing.set_start_method(start_method)
	main()
