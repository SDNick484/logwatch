# Shared by install.sh and update-sources.sh. Sourced, not run.
# The caller defines run (prints, then runs a command) and note (prints a message).

# Try the real operation. busybox `test -r` / `test -x` only look at mode bits and
# ignore ACLs, so they report "no" for access that an ACL grants.
can() {
	case "$1" in
		r) su logwatch -s /bin/sh -c ': <"$1"' sh "$2" 2>/dev/null ;;
		x) su logwatch -s /bin/sh -c 'cd "$1"' sh "$2" 2>/dev/null ;;
	esac
}

# Give logwatch read on one file: read on the file, traverse on each directory above it.
grant_read() {
	command -v setfacl >/dev/null 2>&1 || run apk add --no-cache acl
	_d=$(dirname "$1")
	while [ "$_d" != "/" ]; do
		can x "$_d" || run setfacl -m u:logwatch:x "$_d" || note "setfacl failed on $_d"
		_d=$(dirname "$_d")
	done
	run setfacl -m u:logwatch:r "$1" || note "setfacl failed on $1"
}
