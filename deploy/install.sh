#!/bin/sh
# Install or upgrade logwatch on Alpine Linux (OpenRC). Run as root. Safe to re-run.
#
# It never starts the service, never writes secrets, and never changes permissions on
# your application logs unless you pass --grant-log-access. It installs nothing that logwatch
# can run as root unless you pass --approvals.
# Preview everything first with:  sh deploy/install.sh --dry-run
set -eu

DRY_RUN=0
GRANT=0
APPROVALS=0
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/.." && pwd)
PREFIX=/opt/logwatch
VENV=$PREFIX/venv
ETC=/etc/logwatch
CONFD=/etc/conf.d/logwatch
INITD=/etc/init.d/logwatch
LW=$VENV/bin/logwatch
REPO=SDNick484/logwatch
# The root helper for approvals: its own copy of the code it needs, outside anything a deploy replaces.
ROOT_BIN=/usr/local/sbin/logwatch-root
ROOT_LIB=/usr/local/lib/logwatch-root
ROOT_DATA=/var/lib/logwatch-root
ROOT_RULE=/etc/doas.d/logwatch.conf
ROOT_MODULES="__init__ config limits release root_helper suggest unwatched update"
# On a host deployed by ha-deploy, the program and the service script belong to the deployer.
ADOPTED=0
if [ -e "$PREFIX/current" ]; then
	ADOPTED=1
	LW=$PREFIX/current/venv/bin/logwatch
fi

usage() {
	cat <<EOF
Usage: sh install.sh [--dry-run] [--grant-log-access] [--approvals] [--src DIR]

  --dry-run            print every command without running it; changes nothing
  --grant-log-access   give the logwatch user read access (setfacl u:logwatch:r) to each
                       log file in the config that it cannot already read. Not through symbolic
                       links: declare the real path of the log
  --approvals          install, or update, the root helper and the two doas rules behind Watch
                       and Ignore on a notification (off by default; deploy/install.md)
  --src DIR            source checkout to install from (default: this script's repo)
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
		--dry-run) DRY_RUN=1 ;;
		--grant-log-access) GRANT=1 ;;
		--approvals) APPROVALS=1 ;;
		--src)
			[ $# -ge 2 ] || { echo "install.sh: --src needs a directory" >&2; exit 2; }
			SRC=$2
			shift
			;;
		-h | --help) usage; exit 0 ;;
		*) echo "install.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
	esac
	shift
done

say() { printf '\n== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }
run() {
	printf '+ %s\n' "$*"
	[ "$DRY_RUN" -eq 1 ] || "$@"
}

# The commit checked out in $SRC, or nothing when it is not the top of a git checkout.
source_commit() {
	_top=$(cd "$SRC" && pwd -P)
	[ "$(git -c safe.directory="$_top" -C "$_top" rev-parse --show-toplevel 2>/dev/null)" = "$_top" ] || return 0
	git -c safe.directory="$_top" -C "$_top" rev-parse --verify --quiet HEAD || return 0
}

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
	echo "install.sh: must run as root (or use --dry-run to preview)" >&2
	exit 1
fi
[ -f "$SRC/pyproject.toml" ] || { echo "install.sh: $SRC is not a logwatch checkout" >&2; exit 1; }
[ "$DRY_RUN" -eq 0 ] || echo "DRY RUN: nothing below is executed."

say "Python"
command -v python3 >/dev/null 2>&1 || run apk add --no-cache python3
if command -v python3 >/dev/null 2>&1; then
	if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
		echo "install.sh: Python 3.12 or newer is required, found $(python3 --version 2>&1)" >&2
		exit 1
	fi
	note "$(python3 --version 2>&1) is new enough"
fi

say "User and directories"
getent group logwatch >/dev/null 2>&1 || run addgroup -S logwatch
id logwatch >/dev/null 2>&1 || run adduser -S -D -H -h /var/lib/logwatch -s /sbin/nologin -G logwatch logwatch
run mkdir -p /etc/logwatch /var/lib/logwatch /var/log/logwatch /opt/logwatch
run chown logwatch:logwatch /var/lib/logwatch /var/log/logwatch
run chmod 0750 /var/lib/logwatch /var/log/logwatch

say "Program"
if [ "$ADOPTED" -eq 1 ]; then
	note "deployed by ha-deploy: left the program in $PREFIX/current alone"
else
	commit=$(source_commit)
	[ -x "$VENV/bin/python" ] || run python3 -m venv $VENV
	run $VENV/bin/pip install --quiet --upgrade "$SRC"
	# What /healthz reports: the SHA, then owner/name. Only after pip succeeded, and never a stale one.
	if [ -n "$commit" ]; then
		run sh -c "printf '%s\n' $commit $REPO > $PREFIX/COMMIT"
		run chmod 0644 $PREFIX/COMMIT
	else
		run rm -f $PREFIX/COMMIT
		note "$SRC is not a git checkout (or git is missing): /healthz will report no commit"
	fi
fi

say "Rules and config"
if [ ! -e "$ETC/rules.yaml" ]; then
	run cp "$SRC/rules/default.yaml" $ETC/rules.yaml
elif ! cmp -s "$SRC/rules/default.yaml" "$ETC/rules.yaml"; then
	note "kept your $ETC/rules.yaml; current defaults are in $SRC/rules/default.yaml"
fi
if [ ! -e "$ETC/config.yaml" ]; then
	run sh -c "$LW suggest-config > $ETC/config.yaml"
	note "drafted $ETC/config.yaml from the running services: review it before starting"
else
	note "kept your $ETC/config.yaml"
fi
run chown root:logwatch $ETC/config.yaml $ETC/rules.yaml
run chmod 0640 $ETC/config.yaml $ETC/rules.yaml

say "Secrets file and service script"
if [ ! -e "$CONFD" ]; then
	run install -m 0600 -o root -g root "$SRC/deploy/logwatch.confd.example" $CONFD
	note "created $CONFD with empty values (root only)"
else
	note "kept your $CONFD"
fi
[ "$ADOPTED" -eq 1 ] || run install -m 0755 "$SRC/deploy/logwatch.initd" $INITD

say "Approvals helper"
if [ "$APPROVALS" -eq 1 ]; then
	[ -x /usr/bin/python3 ] || run apk add --no-cache python3 # the helper names this one, not the PATH
	/usr/bin/python3 -I -c 'import yaml' 2>/dev/null || run apk add --no-cache py3-yaml
	[ -x /usr/bin/doas ] || run apk add --no-cache doas
	run rm -f $ROOT_RULE # no rule while the helper is being replaced; the last step puts it back
	run rm -rf $ROOT_LIB
	run install -d -m 0755 -o root -g root /usr/local/sbin $ROOT_LIB $ROOT_LIB/logwatch /etc/doas.d
	for m in $ROOT_MODULES; do
		run install -m 0644 -o root -g root "$SRC/src/logwatch/$m.py" "$ROOT_LIB/logwatch/$m.py"
	done
	run install -m 0755 -o root -g root "$SRC/deploy/logwatch-root" $ROOT_BIN
	run install -d -m 0700 -o root -g root $ROOT_DATA # its count of changes per day
	run /usr/bin/python3 -IB -c "import sys; sys.path.insert(0, '$ROOT_LIB'); import logwatch.root_helper"
	run doas -C "$SRC/deploy/logwatch.doas"
	run install -m 0400 -o root -g root "$SRC/deploy/logwatch.doas" $ROOT_RULE
	note "the logwatch user may now run these two commands as root, and nothing else:"
	grep '^permit' "$SRC/deploy/logwatch.doas" | while IFS= read -r rule; do note "  $rule"; done
	note "to turn that off: rm $ROOT_RULE"
elif [ -e $ROOT_BIN ]; then
	stale=0
	cmp -s "$SRC/deploy/logwatch-root" $ROOT_BIN || stale=1
	for m in $ROOT_MODULES; do cmp -s "$SRC/src/logwatch/$m.py" "$ROOT_LIB/logwatch/$m.py" || stale=1; done
	if [ "$stale" -eq 1 ]; then
		note "left $ROOT_BIN alone; it differs from this checkout. To update it, add --approvals"
	else
		note "$ROOT_BIN is installed and current"
	fi
else
	note "not installed (the default); --approvals installs it"
fi

say "Log read access"
if [ "$DRY_RUN" -eq 1 ] && [ ! -x "$LW" ]; then
	if [ "$GRANT" -eq 1 ]; then
		echo "+ setfacl -m u:logwatch:r <each log file in the config that logwatch cannot read>"
	else
		note "would list the log files logwatch cannot read; --grant-log-access would fix them"
	fi
else
	. "$HERE/log-access.sh"
	list=$(mktemp)
	"$LW" list-logs "$ETC/config.yaml" >"$list" 2>/dev/null || note "could not read $ETC/config.yaml yet"
	blocked=0
	while IFS= read -r f; do
		case "$f" in /var/log/logwatch/*) continue ;; esac
		state=$(log_state "$f")
		case "$state" in
			missing) note "missing (fix the path in the config, or ignore until the app writes it): $f" ;;
			readable) ;;
			unreadable)
				if [ "$GRANT" -eq 0 ]; then
					blocked=1
					note "not readable by logwatch: $f"
				else
					grant_read "$f"
					if [ "$DRY_RUN" -eq 0 ] && [ "$(log_state "$f")" != readable ]; then
						blocked=1
						note "STILL not readable by logwatch: $f"
					fi
				fi
				;;
			*) note "not readable by logwatch, and given no ACL: $f (${state#refused: })" ;;
		esac
	done <"$list"
	rm -f "$list"
	if [ "$blocked" -eq 1 ] && [ "$GRANT" -eq 1 ]; then
		note "ACLs did not take for the files marked STILL. The filesystem may not support"
		note "ACLs; grant access another way (group ownership) or remove them from the config."
	elif [ "$blocked" -eq 1 ]; then
		note "re-run with --grant-log-access to add a read-only ACL for each file above"
		note "(read on the file, traverse on its directories), or grant access yourself."
		note "logwatch reports unreadable files as a low alert."
	fi
fi

say "Config check (as the logwatch user)"
# In a session of its own, without this terminal: it runs as another user.
run sh -c "set -a; . $CONFD; set +a; out=\$(setsid su logwatch -s /bin/sh -c '$LW check-config $ETC/config.yaml' </dev/null 2>&1); rc=\$?; printf '%s\n' \"\$out\"; exit \$rc" ||
	note "check-config reported a problem (see above); fix it before starting"

if [ "$ADOPTED" -eq 1 ]; then
	say "Done. ha-deploy deploys the program and the service script on this host."
	exit 0
fi

cat <<EOF

== Done. The service is installed but NOT started. Next:

  1. Put your tokens in $CONFD
       vim $CONFD
  2. Review $ETC/config.yaml: set notify.base_url and notify.service,
     and check each source's log paths
       vim $ETC/config.yaml
  3. Try one cycle by hand (sends a real notification if something is down):
       ( set -a; . $CONFD; set +a; su logwatch -s /bin/sh -c '$LW once tier1 $ETC/config.yaml' )
  4. Start it and enable it at boot:
       rc-update add logwatch default
       rc-service logwatch start

  To remove everything, see the Uninstall section of deploy/install.md.
EOF
