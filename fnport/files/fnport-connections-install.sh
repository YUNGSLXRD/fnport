#!/bin/sh
# Share a compatible executable only. The fnport process owns its configuration.
set -eu
umask 077

RUN=/var/run/fnport-connections
DEST=/usr/lib/fnport-connections

fail() {
	printf '{"state":"failed","error":"%s"}\n' "$1" > "$RUN/action.json"
	exit 1
}

mkdir -p "$RUN" "$DEST"
chmod 700 "$RUN"

package_version=$(cat /usr/share/fnport/version) || fail invalid_package_version
version=${package_version%%-r*}
case "$version" in ''|*[!0-9.]*) fail invalid_package_version ;; esac
revision=${package_version#"$version-r"}
[ "$revision" != "$package_version" ] || fail invalid_package_version
case "$revision" in ''|*[!0-9]*) fail invalid_package_version ;; esac

architecture=$(ubus call system board | jsonfilter -e '@.release.architecture' || true)
if [ -z "$architecture" ] && [ -r /etc/openwrt_release ]; then
	. /etc/openwrt_release
	architecture=${DISTRIB_ARCH:-}
fi
case "$architecture" in
	x86_64*) target=linux-amd64 ;;
	aarch64*) target=linux-arm64 ;;
	arm_cortex-a*|armv7*|arm_mpcore*) target=linux-armv7 ;;
	arm_arm11*|armv6*) target=linux-armv6 ;;
	arm*) target=linux-armv5 ;;
	mipsel*|mipsle*) target=linux-mipsle-softfloat ;;
	mips*) target=linux-mips-softfloat ;;
	*) fail unsupported_architecture ;;
esac

# Stage on flash and keep 2 MiB available for the running router.
reserve_kb=2048
available_kb() {
	df -Pk "$DEST" | awk 'NR==2 {print $4}'
}
require_space() {
	local free
	free=$(available_kb)
	[ "${free:-0}" -ge "$(($1 + reserve_kb))" ] || fail insufficient_storage
}

require_space 1

ensure_deps() {
	[ "${FNPORT_TEST_ROOTFS:-0}" != 1 ] || return 0
	need_pkgs=
	[ -e /etc/ssl/certs/ca-certificates.crt ] || need_pkgs="$need_pkgs ca-bundle"
	ip -j -4 rule show >/dev/null 2>&1 || need_pkgs="$need_pkgs ip-full"
	[ -e /dev/net/tun ] || [ -d /sys/module/tun ] || need_pkgs="$need_pkgs kmod-tun"
	[ -d /sys/module/nft_tproxy ] || modprobe -q nft_tproxy 2>/dev/null || need_pkgs="$need_pkgs kmod-nft-tproxy"
	[ -n "$need_pkgs" ] || return 0

	if command -v apk >/dev/null 2>&1; then
		apk update >/dev/null 2>&1 || fail deps_install_failed
		# shellcheck disable=SC2086
		apk add $need_pkgs >/dev/null 2>&1 || fail deps_install_failed
	elif command -v opkg >/dev/null 2>&1; then
		opkg update >/dev/null 2>&1 || fail deps_install_failed
		# shellcheck disable=SC2086
		opkg install $need_pkgs >/dev/null 2>&1 || fail deps_install_failed
	else
		fail deps_install_failed
	fi
}

ensure_deps

work=$(mktemp -d "$DEST/.install.XXXXXX")
changed=
cleanup() {
	local path previous restore_failed=0
	for path in $changed; do
		previous="$work/previous/${path##*/}"
		if [ -L "$previous" ]; then
			mv -f "$previous" "$path" || restore_failed=1
		elif [ -f "$previous" ]; then
			[ "$previous" -ef "$path" ] || mv -f "$previous" "$path" || restore_failed=1
		else
			rm -f "$path" || restore_failed=1
		fi
	done
	if [ "$restore_failed" = 1 ]; then
		printf '{"state":"failed","error":"install_rollback_failed"}\n' > "$RUN/action.json"
	else
		rm -rf "$work"
	fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM

base="https://github.com/YUNGSLXRD/fnport/releases/download/components-v$version"
api_meta="https://api.github.com/repos/YUNGSLXRD/fnport/releases/tags/components-v$version"
helper="fnport-connections-$target.tar.gz"

# OpenWrt ash measures the per-file limit in 512-byte blocks.
fetch() (
	media=${3:-}
	free=$(available_kb)
	limit=$((${free:-0} - reserve_kb))
	[ "$limit" -gt 0 ] || return 1
	if [ "${4:-0}" -gt 0 ] && [ "$limit" -gt "$4" ]; then
		limit=$4
	fi
	ulimit -f "$((limit * 2))" || return 1
	if command -v uclient-fetch >/dev/null 2>&1; then
		if [ -n "$media" ]; then
			uclient-fetch -q --timeout=90 --header="Accept: $media" -O "$2" "$1"
		else
			uclient-fetch -q --timeout=90 -O "$2" "$1"
		fi
	elif command -v wget >/dev/null 2>&1; then
		if [ -n "$media" ]; then
			wget -q -T 90 --header="Accept: $media" -O "$2" "$1"
		else
			wget -q -T 90 -O "$2" "$1"
		fi
	else
		if [ -n "$media" ]; then
			curl -fsSL --connect-timeout 15 --max-time 90 -H "Accept: $media" -o "$2" "$1"
		else
			curl -fsSL --connect-timeout 15 --max-time 90 -o "$2" "$1"
		fi
	fi
)

fetch_component() {
	asset_name=$1
	dest_file=$2
	if fetch "$base/$asset_name" "$dest_file" '' "${3:-0}"; then
		return 0
	fi
	rm -f "$dest_file"
	if [ ! -s "$work/release.json" ]; then
		fetch "$api_meta" "$work/release.json" "application/vnd.github+json" 256 || return 1
	fi
	asset_api=$(jsonfilter -i "$work/release.json" -e "@.assets[@.name=\"$asset_name\"].url" 2>/dev/null || true)
	case "$asset_api" in
		https://api.github.com/repos/YUNGSLXRD/fnport/releases/assets/*)
			fetch "$asset_api" "$dest_file" "application/octet-stream" "${3:-0}"
			;;
		*)
			return 1
			;;
	esac
}

# Budget the verified tar's actual unpacked size before extraction.
stage_archive() {
	local member staged
	name=$1
	kind=$2
	shift 2
	hash=$(awk -v file="$name" '$2==file {print $1}' "$work/SHA256SUMS.txt")
	[ "${#hash}" -eq 64 ] || fail "${kind}_hash_missing"
	archive="$work/$name"
	require_space 1
	if ! fetch_component "$name" "$archive"; then
		require_space 1
		fail "${kind}_download_failed"
	fi
	printf '%s  %s\n' "$hash" "$archive" | sha256sum -c - > /dev/null || fail "${kind}_checksum_failed"
	bytes=$(set -o pipefail; gzip -dc "$archive" | wc -c) || fail "${kind}_archive_invalid"
	require_space "$(((bytes + 1023) / 1024))"
	tar -xzf "$archive" -C "$work/$kind" "$@" || fail "${kind}_archive_invalid"
	# The release archives carry the build runner's ownership.
	for member do
		staged="$work/$kind/$member"
		[ -f "$staged" ] && [ -s "$staged" ] && [ ! -L "$staged" ] || fail "${kind}_archive_invalid"
		chown 0:0 "$staged" || fail "${kind}_archive_invalid"
	done
	rm "$archive"
}

mkdir "$work/helper" "$work/core"
fetch_component "SHA256SUMS.txt" "$work/SHA256SUMS.txt" 64 || fail release_unreachable
stage_archive "$helper" helper fnport-connections-helper LICENSES.txt SOURCES.txt
new_helper="$work/helper/fnport-connections-helper"
chmod 755 "$new_helper"
[ "$("$new_helper" version)" = "v$package_version" ] || fail helper_version_mismatch

dest_path=$(readlink -f "$DEST")
for candidate in /usr/bin/sing-box /usr/sbin/sing-box /usr/bin/sing-box-forkop /usr/sbin/sing-box-forkop; do
	[ -x "$candidate" ] || continue
	candidate=$(readlink -f "$candidate") || continue
	case "$candidate" in "$dest_path"/*) continue ;; esac
	if "$new_helper" check-core "$candidate" >/dev/null 2>&1; then
		ln -s "$candidate" "$work/core/sing-box"
		break
	fi
done

if [ ! -L "$work/core/sing-box" ]; then
	core=$(jsonfilter -i /usr/share/fnport/connections-cores.json -e "@.targets[\"$target\"].archive")
	[ "$core" = "fnport-sing-box-$target.tar.gz" ] || fail core_manifest_invalid
	stage_archive "$core" core sing-box LICENSE SOURCES.txt
	chmod 755 "$work/core/sing-box"
	"$new_helper" check-core "$work/core/sing-box" >/dev/null 2>&1 || fail core_archive_invalid
fi

# Keep the previous files linked until the new binaries and metadata are in place.
publish_file() {
	local source="$1" path="$2" previous="$work/previous/${2##*/}"
	[ ! -d "$path" ] || fail install_failed
	if [ -L "$path" ]; then
		ln -s "$(readlink "$path")" "$previous" || fail install_failed
	elif [ -f "$path" ]; then
		ln "$path" "$previous" || fail install_failed
	elif [ -e "$path" ]; then
		fail install_failed
	fi
	changed="$path $changed"
	if [ -n "$source" ]; then
		mv -f "$source" "$path" || fail install_failed
	else
		rm -f "$path" || fail install_failed
	fi
}

mkdir "$work/previous"
printf '%s\n' "$package_version" > "$work/helper-version"
publish_file "$work/helper/LICENSES.txt" "$DEST/helper-LICENSES.txt"
publish_file "$work/helper/SOURCES.txt" "$DEST/helper-SOURCES.txt"
if [ -L "$work/core/sing-box" ]; then
	publish_file '' "$DEST/sing-box-LICENSE.txt"
	publish_file '' "$DEST/sing-box-SOURCES.txt"
else
	publish_file "$work/core/LICENSE" "$DEST/sing-box-LICENSE.txt"
	publish_file "$work/core/SOURCES.txt" "$DEST/sing-box-SOURCES.txt"
fi
publish_file "$work/core/sing-box" "$DEST/sing-box"
publish_file "$new_helper" /usr/libexec/fnport-connections-helper
publish_file "$work/helper-version" "$DEST/helper-version"
changed=

if [ "$(uci -q get fnport_connections.main.enabled || true)" = 1 ]; then
	/etc/init.d/fnport-connections restart || fail service_restart_failed
fi
