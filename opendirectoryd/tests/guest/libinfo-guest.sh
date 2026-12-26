#!/bin/sh
# Guest test for task 1.3: opendirectoryd serves directory accounts to Libinfo and leaves flat-file accounts alone.
# Run inside a Darling prefix, as root, with an opendirectoryd built from this tree installed and running
# (the LaunchDaemon plist registers com.apple.system.opendirectoryd.libinfo). Usage:
#   libinfo-guest.sh [FLATUSER]     FLATUSER: the prefix user (default: first account with uid >= 500 in /etc/passwd)
# Steps: 1 compile libinfo-guest.c; 2 write two dslocal record files (DSLOCAL-FORMAT.md): user oddtest
# (uid 24001) and group oddgrp (gid 24001, members oddtest and FLATUSER); 3 wait for the daemon to serve them
# (it stats the files on every request, so a retry loop of at most 10 s); 4 run the "present" checks in a
# fresh process; 5 remove the records and run the "absent" checks in another fresh process. Both record
# files are removed on exit.
set -u
DIR=$(cd "$(dirname "$0")" && pwd)
BASE=/var/db/dslocal/nodes/Default
USERF=$BASE/users/oddtest.plist GROUPF=$BASE/groups/oddgrp.plist
NAME=oddtest UID_=24001 GROUP=oddgrp GID_=24001
UUID_U=7a1d0c3e-0000-4000-8000-0000000024a1 UUID_G=7a1d0c3e-0000-4000-8000-0000000024a2
CREATED=0

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
[ ! -e "$USERF" ] && [ ! -e "$GROUPF" ] || { echo "refusing to overwrite existing $USERF or $GROUPF"; exit 2; }
FLAT=${1:-$(awk -F: '$3 >= 500 && $1 !~ /^#/ { print $1; exit }' /etc/passwd)}
[ -n "$FLAT" ] || { echo "no flat-file user with uid >= 500; pass one"; exit 2; }

OUT=$(mktemp "${TMPDIR:-/tmp}/libinfo-guest.XXXXXX") || exit 2
cleanup() {
	[ "$CREATED" = 1 ] && rm -f "$USERF" "$GROUPF" "$USERF.tmp" "$GROUPF.tmp"
	rm -f "$OUT"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

${CC:-cc} -Wall -o "$OUT" "$DIR/libinfo-guest.c" || exit 2

# Refuse to run when the test names or ids already exist, in the flat files or through libc (any module).
if grep -Eq "^($NAME|$GROUP):" /etc/passwd /etc/master.passwd /etc/group 2>/dev/null ||
   awk -F: -v u="$UID_" '$1 !~ /^#/ && $3 == u { f = 1 } END { exit !f }' /etc/passwd /etc/master.passwd 2>/dev/null ||
   awk -F: -v g="$GID_" '$1 !~ /^#/ && $3 == g { f = 1 } END { exit !f }' /etc/group 2>/dev/null; then
	echo "refusing to run: $NAME/$GROUP or id $UID_/$GID_ already in a flat file"; exit 2
fi
"$OUT" absent "$NAME" "$GROUP" "$UID_" "$GID_" >/dev/null || { echo "refusing to run: $NAME/$GROUP or id $UID_/$GID_ already resolves"; exit 2; }

CREATED=1
mkdir -p "$BASE/users" "$BASE/groups"
# Written under a name the daemon ignores (no .plist suffix), then renamed into place.
cat > "$USERF.tmp" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>dsAttrTypeDarling:DSLocalFormatVersion</key><array><string>1</string></array>
	<key>dsAttrTypeStandard:RecordName</key><array><string>$NAME</string></array>
	<key>dsAttrTypeStandard:UniqueID</key><array><string>$UID_</string></array>
	<key>dsAttrTypeStandard:PrimaryGroupID</key><array><string>$GID_</string></array>
	<key>dsAttrTypeStandard:RealName</key><array><string>Opendirectoryd Guest Test</string></array>
	<key>dsAttrTypeStandard:NFSHomeDirectory</key><array><string>/var/empty</string></array>
	<key>dsAttrTypeStandard:UserShell</key><array><string>/usr/bin/false</string></array>
	<key>dsAttrTypeStandard:GeneratedUID</key><array><string>$UUID_U</string></array>
</dict>
</plist>
PLISTEOF
cat > "$GROUPF.tmp" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>dsAttrTypeDarling:DSLocalFormatVersion</key><array><string>1</string></array>
	<key>dsAttrTypeStandard:RecordName</key><array><string>$GROUP</string></array>
	<key>dsAttrTypeStandard:PrimaryGroupID</key><array><string>$GID_</string></array>
	<key>dsAttrTypeStandard:GeneratedUID</key><array><string>$UUID_G</string></array>
	<key>dsAttrTypeStandard:GroupMembership</key><array><string>$NAME</string><string>$FLAT</string></array>
</dict>
</plist>
PLISTEOF
mv "$GROUPF.tmp" "$GROUPF"
mv "$USERF.tmp" "$USERF"

i=0
until id "$NAME" >/dev/null 2>&1; do
	i=$((i + 1))
	[ $i -le 10 ] || { echo "FAIL directory user never resolved: is opendirectoryd running with the libinfo service registered?"; exit 1; }
	sleep 1
done

rc=0
"$OUT" present "$NAME" "$UID_" "$GROUP" "$GID_" "$FLAT" || rc=1
rm -f "$USERF" "$GROUPF"
i=0
while id "$NAME" >/dev/null 2>&1; do
	i=$((i + 1))
	[ $i -le 10 ] || break
	sleep 1
done
"$OUT" absent "$NAME" "$GROUP" "$UID_" "$GID_" || rc=1
[ $rc = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $rc
