#!/bin/sh
set -eu
[ "${FNPORT_TEST_ROOTFS:-}" = 1 ] && [ -f /root/fnport-tests/tests/check-policy.uc ] || exit 2
mkdir -p /root/fnport-tests/mock-bin /tmp /var/run/fnport-connections
chmod 700 /var/run/fnport-connections
cat > /root/fnport-tests/mock-bin/ubus <<'MOCK'
#!/bin/sh
case "$2" in
 network.interface.wan) echo '{"up":true,"l3_device":"eth0"}';;
 network.interface.lan) echo '{"up":true,"l3_device":"br-lan"}';;
 *) exit 1;;
esac
MOCK
chmod 700 /root/fnport-tests/mock-bin/ubus
export PATH=/root/fnport-tests/mock-bin:/usr/sbin:/usr/bin:/sbin:/bin
cat > /etc/config/fnport_connections <<'CONFIG'
config connections 'main'
 option enabled '1'
 option protocol 'vless'
 option profile 'fixture-profile'
 list device '02:00:00:00:00:01'
 option epic '1'
 option discord '1'
 option dns_mode 'https'
 option dns_provider 'quad9'
 option local_dns '192.168.10.1'
 option wan_interface 'wan'
 list lan_interface 'lan'
 option fake_ttl '3'
CONFIG
chmod 600 /etc/config/fnport_connections
ucode /root/fnport-tests/fnport/files/connections-config.uc > /tmp/connections-config.json
ucode -e 'import {readfile} from "fs";let c=json(readfile("/tmp/connections-config.json"));if(c.wan!="eth0"||c.lan[0]!="br-lan"||c.epic_islands!==false||!c.discord||c.profile!="fixture-profile"||c.devices[0]!="02:00:00:00:00:01"||c.dns_provider!="quad9"||c.local_dns!="192.168.10.1")die("UCI conversion failed");printf("UCI conversion: passed\n");'
uci set fnport_connections.main.epic_islands=1
uci set fnport_connections.main.epic=0
uci set fnport_connections.main.discord=0
ucode /root/fnport-tests/fnport/files/connections-config.uc > /var/run/fnport-connections/config.json
ucode -e 'import {readfile} from "fs"; let c=json(readfile("/var/run/fnport-connections/config.json")); if(!c.epic_islands||c.epic||c.discord)die("islands are not independent");printf("Island UCI migration and independent flag: passed\n");'
uci revert fnport_connections
ucode /root/fnport-tests/fnport/files/fnport-connectionsctl.uc status > /tmp/connection-status.json
ucode -e 'import {readfile} from "fs";let c=json(readfile("/tmp/connection-status.json"));if(c.state!="stopped"||c.profile!=null||c.private_key!=null)die("unsafe status");printf("status fields: passed\n");'
for file in fnport-check.uc connections-config.uc fnport-connectionsctl.uc; do
 ucode -c -o /tmp/fnport-test.ucb "/root/fnport-tests/fnport/files/$file"
done

# Exercise the same detached action used by the LuCI button; stub only the
# network registration so a successful test never creates a Cloudflare account.
mkdir -p /usr/libexec
cp /root/fnport-tests/fnport/files/fnport-connections-action.sh /usr/libexec/fnport-connections-action
cat > /usr/libexec/fnport-connections-helper <<'MOCK'
#!/bin/sh
[ "$1" = register-warp ] && [ "$2" = eth0 ]
MOCK
chmod 755 /usr/libexec/fnport-connections-action /usr/libexec/fnport-connections-helper
ctl=/root/fnport-tests/fnport/files/fnport-connectionsctl.uc
unset IPKG_INSTROOT
register_state() {
 ucode "$ctl" register > /dev/null
 for attempt in 1 2 3 4 5; do
  state=$(ucode "$ctl" status | jsonfilter -e '@.action.state')
  if [ "$state" != running ]; then printf '%s\n' "$state"; return; fi
  sleep 1
 done
 return 1
}
[ "$(register_state)" = done ]
uci set fnport_connections.main.wan_interface=missing
[ "$(register_state)" = failed ]
[ "$(ucode "$ctl" status | jsonfilter -e '@.action.error')" = wan_unavailable ]
uci revert fnport_connections.main.wan_interface
echo 'WARP registration action and missing WAN: passed'
