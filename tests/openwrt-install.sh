#!/bin/sh
# Only the disposable OpenWrt test rootfs may run these installation fixtures.
set -eu
[ "${FNPORT_TEST_ROOTFS:-}" = 1 ] && [ -f /root/fnport-tests/tests/openwrt-config.sh ] || exit 2
FIX=/root/fnport-tests/components
case "$(uname -m)" in aarch64|arm64) target=linux-arm64; arch=aarch64_generic;; x86_64) target=linux-amd64; arch=x86_64;; *) exit 2;; esac
helper=fnport-connections-$target.tar.gz
core=fnport-sing-box-$target.tar.gz
[ -s "$FIX/$helper" ] && [ -s "$FIX/$core" ] || exit 2
(cd "$FIX" && sha256sum "$helper" "$core" > SHA256SUMS.txt)
tar -xzf "$FIX/$helper" -C "$FIX" fnport-connections-helper
helper_version=$("$FIX/fnport-connections-helper" version)
case "$helper_version" in v[0-9]*-r[0-9]*) ;; *) echo 'Expected a versioned test helper' >&2; exit 2;; esac
rm "$FIX/fnport-connections-helper"
package_version=${helper_version#v}
printf 'components-%s\n' "${helper_version%%-r*}" > "$FIX/release-tag"
dest=/usr/lib/fnport-connections
mkdir -p /root/fnport-tests/install-bin /usr/share/fnport /usr/libexec /etc/init.d /etc/fnport/connections "$dest" "$FIX/old"
cp /root/fnport-tests/fnport/files/connections-cores.json /usr/share/fnport/
printf '%s\n' "$package_version" > /usr/share/fnport/version
printf 'test-persistent-profile\n' > /etc/fnport/connections/install-fixture
cat > "$FIX/old/fnport-connections-helper" <<'MOCK'
#!/bin/sh
[ "$1" = version ] || exit 1
printf 'v0.7.3\n'
MOCK
chmod 755 "$FIX/old/fnport-connections-helper"
cp "$FIX/old/fnport-connections-helper" /usr/libexec/fnport-connections-helper
printf 'old license\n' > "$FIX/old/LICENSES.txt"
printf 'old sources\n' > "$FIX/old/SOURCES.txt"
cp "$FIX/old/LICENSES.txt" "$dest/helper-LICENSES.txt"
cp "$FIX/old/SOURCES.txt" "$dest/helper-SOURCES.txt"
tar -xzf "$FIX/$core" -C "$dest" sing-box
(cd "$FIX/old" && tar -czf "$helper" fnport-connections-helper LICENSES.txt SOURCES.txt && sha256sum "$helper" > SHA256SUMS.txt)
cat > /root/fnport-tests/install-bin/ubus <<MOCK
#!/bin/sh
if [ "\${FNPORT_NO_BOARD_ARCH:-0}" = 1 ]; then
 printf '{"release":{}}\n'
 exit 0
fi
printf '{"release":{"architecture":"$arch"}}\n'
MOCK
cat > /root/fnport-tests/install-bin/df <<'MOCK'
#!/bin/sh
printf 'Filesystem 1024-blocks Used Available Capacity Mounted\n'
printf 'fixture 1000000 0 %s 0%% /\n' "${FNPORT_FREE_KB:-500000}"
MOCK
cat > /root/fnport-tests/install-bin/uclient-fetch <<'MOCK'
#!/bin/sh
set -eu
url= dest=
while [ "$#" -gt 0 ]; do
 case "$1" in -O) dest=$2; shift 2;; -*) shift;; *) url=$1; shift;; esac
done
fixture=/root/fnport-tests/components
release=$(cat "$fixture/release-tag")
case "$url" in "https://github.com/YUNGSLXRD/fnport/releases/download/$release/"*) ;; *) exit 3;; esac
name=${url##*/}
case "$name" in SHA256SUMS.txt|fnport-connections-linux-*.tar.gz|fnport-sing-box-linux-*.tar.gz) ;; *) exit 2;; esac
case "$name" in fnport-sing-box-*) echo core >> /root/fnport-tests/downloads;; esac
if [ "${FNPORT_OLD_HELPER:-0}" = 1 ]; then
 fixture=$fixture/old
fi
if [ "${FNPORT_BAD_HASH:-0}" = 1 ] && [ "$name" = SHA256SUMS.txt ]; then
 awk '{print "0000000000000000000000000000000000000000000000000000000000000000  " $2}' "$fixture/$name" > "$dest"
else
 cp "$fixture/$name" "$dest"
fi
MOCK
cat > /root/fnport-tests/install-bin/mv <<'MOCK'
#!/bin/sh
if [ "${FNPORT_FAIL_PUBLISH:-0}" = 1 ]; then
 case "$2" in */.install.*/helper-version) exit 1;; esac
fi
exec /bin/busybox mv "$@"
MOCK
cat > /etc/init.d/fnport-connections <<'MOCK'
#!/bin/sh
[ "$1" = restart ] || exit 2
expected=$(cat /usr/share/fnport/version)
[ "$(cat /usr/lib/fnport-connections/helper-version)" = "$expected" ] || exit 3
[ "$(/usr/libexec/fnport-connections-helper version)" = "v$expected" ] || exit 3
printf 'restart\n' >> /root/fnport-tests/installer-restarts
MOCK
chmod 700 /root/fnport-tests/install-bin/* /etc/init.d/fnport-connections
export PATH=/root/fnport-tests/install-bin:/usr/sbin:/usr/bin:/sbin:/bin
: > /root/fnport-tests/installer-restarts
uci set fnport_connections.main.enabled=1
installer=/root/fnport-tests/fnport/files/fnport-connections-install.sh
cp "$installer" /usr/libexec/fnport-connections-install
action=/root/fnport-tests/fnport/files/fnport-connections-action.sh
chmod 755 /usr/libexec/fnport-connections-install
config_before=$(uci export fnport_connections)
configctl=/root/fnport-tests/fnport/files/fnport-connectionsctl.uc
[ "$(ucode "$configctl" status | jsonfilter -e '@.update_components')" = true ]
before=$(sha256sum /usr/libexec/fnport-connections-helper "$dest/sing-box" "$dest/helper-LICENSES.txt" "$dest/helper-SOURCES.txt")
if FNPORT_OLD_HELPER=1 sh "$action" install; then echo 'old helper accepted' >&2; exit 1; fi
grep -q helper_version_mismatch /var/run/fnport-connections/action.json
if FNPORT_FAIL_PUBLISH=1 sh "$action" install; then echo 'failed publish accepted' >&2; exit 1; fi
grep -q install_failed /var/run/fnport-connections/action.json
[ "$before" = "$(sha256sum /usr/libexec/fnport-connections-helper "$dest/sing-box" "$dest/helper-LICENSES.txt" "$dest/helper-SOURCES.txt")" ]
[ ! -e "$dest/helper-version" ]
[ ! -s /root/fnport-tests/installer-restarts ]
FNPORT_NO_BOARD_ARCH=1 sh "$installer"
[ -x /usr/libexec/fnport-connections-helper ]
[ -x /usr/lib/fnport-connections/sing-box ]
[ "$(ls -ln /usr/libexec/fnport-connections-helper | awk '{print $3 ":" $4}')" = 0:0 ]
[ "$(ls -ln "$dest/sing-box" | awk '{print $3 ":" $4}')" = 0:0 ]
[ "$(/usr/libexec/fnport-connections-helper version)" = "$helper_version" ]
[ "$(cat "$dest/helper-version")" = "$package_version" ]
/usr/lib/fnport-connections/sing-box version >/dev/null
[ "$(cat /etc/fnport/connections/install-fixture)" = test-persistent-profile ]
[ "$(uci export fnport_connections)" = "$config_before" ]
[ "$(wc -l < /root/fnport-tests/installer-restarts)" -eq 1 ]
before=$(sha256sum /usr/libexec/fnport-connections-helper /usr/lib/fnport-connections/sing-box)
if FNPORT_BAD_HASH=1 sh "$installer" 2>/dev/null; then echo 'bad hash accepted' >&2; exit 1; fi
grep -q helper_checksum_failed /var/run/fnport-connections/action.json
[ "$before" = "$(sha256sum /usr/libexec/fnport-connections-helper /usr/lib/fnport-connections/sing-box)" ]
[ "$(wc -l < /root/fnport-tests/installer-restarts)" -eq 1 ]
if FNPORT_FREE_KB=1 sh "$installer"; then echo 'low storage accepted' >&2; exit 1; fi
grep -q insufficient_storage /var/run/fnport-connections/action.json
helper_bytes=$(wc -c < "$FIX/$helper")
if FNPORT_FREE_KB="$((2048 + (helper_bytes + 1023) / 1024))" sh "$installer"; then echo 'insufficient extraction space accepted' >&2; exit 1; fi
grep -q insufficient_storage /var/run/fnport-connections/action.json
[ "$before" = "$(sha256sum /usr/libexec/fnport-connections-helper /usr/lib/fnport-connections/sing-box)" ]
[ "$(find /usr/lib/fnport-connections -maxdepth 1 -type d -name '.install.*' | wc -l)" -eq 0 ]
cp /usr/lib/fnport-connections/sing-box "$FIX/system-core"
cat > /usr/bin/sing-box <<'MOCK'
#!/bin/sh
if [ "$1" = version ]; then
 /root/fnport-tests/components/system-core version | sed '1s/$/-r1/'
elif [ "$1" = check ] && [ "${FNPORT_REJECT_CONFIG:-0}" = 1 ]; then
 exit 1
else
 exec /root/fnport-tests/components/system-core "$@"
fi
MOCK
chmod 755 /usr/bin/sing-box
system_hash=$(sha256sum /usr/bin/sing-box)
: > /root/fnport-tests/downloads
helper_bytes=$(gzip -dc "$FIX/$helper" | wc -c)
FNPORT_FREE_KB="$((2048 + (helper_bytes + 1023) / 1024))" sh "$installer"
[ "$(readlink /usr/lib/fnport-connections/sing-box)" = /usr/bin/sing-box ]
[ ! -s /root/fnport-tests/downloads ]
[ ! -e "$dest/sing-box-LICENSE.txt" ]
[ ! -e "$dest/sing-box-SOURCES.txt" ]
[ "$(ucode "$configctl" status | jsonfilter -e '@.update_components')" = false ]
[ "$(ucode "$configctl" status | jsonfilter -e '@.system_core')" = true ]
FNPORT_REJECT_CONFIG=1 sh "$installer"
[ ! -L /usr/lib/fnport-connections/sing-box ]
[ -x /usr/lib/fnport-connections/sing-box ]
[ "$(ucode "$configctl" status | jsonfilter -e '@.system_core')" = false ]
[ "$(cat /root/fnport-tests/downloads)" = core ]
[ "$(sha256sum /usr/bin/sing-box)" = "$system_hash" ]
[ "$(uci export fnport_connections)" = "$config_before" ]
[ "$(cat /etc/fnport/connections/install-fixture)" = test-persistent-profile ]
printf 'component upgrade, version, rollback, storage, system-core reuse and fallback: passed\n'
