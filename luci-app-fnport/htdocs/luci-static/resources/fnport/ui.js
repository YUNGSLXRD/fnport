'use strict';
'require baseclass';

var ERRORS = {
	helper_stopped: _('The connection service stopped unexpectedly.'),
	action_start_failed: _('Could not start the requested operation.'),
	action_stopped: _('The operation stopped before it finished. Try again.'),
	action_running: _('An operation is already running.'),
	invalid_wan_interface: _('Check the WAN interface in Advanced settings.'),
	wan_unavailable: _('The selected WAN interface is unavailable. Check the internet connection.'),
	insufficient_storage: _('Not enough free storage to install connection components.'),
	core_version_mismatch: _('The sing-box version has changed. Update the connection components.'),
	core_features_missing: _('This sing-box build lacks QUIC or uTLS. Update the connection components.'),
	service_restart_failed: _('Components installed, but the connection service could not restart.'),
	unsupported_architecture: _('This router architecture is not supported.'),
	deps_install_failed: _('Could not install required OpenWrt network packages (kmod-tun, kmod-nft-tproxy, ip-full, ca-bundle).'),
	release_unreachable: _('Could not download release files from GitHub.'),
	core_download_failed: _('Could not download sing-box.'),
	helper_download_failed: _('Could not download connection components.'),
	helper_version_mismatch: _('The downloaded helper does not match this package.'),
	helper_checksum_failed: _('The downloaded helper failed checksum verification.'),
	core_checksum_failed: _('The downloaded core failed checksum verification.'),
	warp_registration_failed: _('WARP registration failed. You can import a ready .conf file.'),
	warp_key_missing: _('Get a WARP key or import a .conf file first.'),
	warp_key_invalid: _('The saved WARP key could not be read.'),
	warp_no_usable_endpoint: _('No WARP endpoint passed the exit and download check.'),
	selected_connection_unreachable: _('The selected connection does not respond.'),
	tunnel_healthcheck_failed: _('The tunnel stopped responding and was restarted.'),
	subscription_fetch_failed: _('Could not load the subscription. Check the https:// link and connection.'),
	invalid_subscription_url: _('Enter a subscription link starting with https:// or http://.'),
	subscription_missing: _('Load the subscription servers first.'),
	core_exited: _('The connection core stopped.'),
	invalid_native_profile: _('Check the WireGuard / AmneziaWG configuration.'),
	invalid_profile: _('Check the connection link or configuration.'),
	core_profile_rejected: _('The core rejected this connection profile.'),
	select_devices: _('Select at least one device.'),
	select_services: _('Select at least one service.'),
	routing_priority_in_use: _('Another service uses the required routing priority.'),
	routing_table_in_use: _('Another service uses the required routing table.'),
	firewall_table_in_use: _('A connection instance is already using the firewall table.')
};

function errorText(code) {
	return ERRORS[code] || _('Connection error: %s').format(code || _('unknown'));
}

function flagEmoji(country) {
	if (!/^[A-Z]{2}$/.test(country || ''))
		return '';
	return String.fromCodePoint(127397 + country.charCodeAt(0), 127397 + country.charCodeAt(1)) + ' ';
}

function cityName(c) {
	return { frankfurt: _('Frankfurt'), london: _('London'), paris: _('Paris') }[c] || _('Europe');
}

// AWS EU regions by prefix, same table as fnport-check: the report shows cities, not addresses
function cityOf(ip) {
	var o = ip.split('.').map(Number), x = o[0], y = o[1];
	if ((x == 3 && y >= 64 && y <= 79) || (x == 18 && y >= 153 && y <= 159) || (x == 35 && y >= 156 && y <= 159))
		return 'frankfurt';
	if ((x == 3 && y >= 8 && y <= 11) || (x == 18 && ((y >= 130 && y <= 135) || (y >= 168 && y <= 171))) ||
	    (x == 13 && y >= 40 && y <= 43) || (x == 35 && y >= 176 && y <= 179))
		return 'london';
	if ((x == 13 && y >= 36 && y <= 39) || (x == 15 && (y == 188 || y == 236 || y == 237)) || (x == 35 && (y == 180 || y == 181)) || (x == 51 && y == 44))
		return 'paris';
	return null;
}

function facts(rows) {
	return E('dl', { 'class': 'fp-facts' }, rows.reduce(function(nodes, row) {
		return nodes.concat([ E('dt', {}, [ row[0] ]), E('dd', {}, [ row[1] ]) ]);
	}, []));
}

function connectionFacts(st) {
	var labels = {
		connected: _('Connected'), starting: _('Starting'), selecting_exit: _('Choosing a WARP exit'),
		failed: _('Connection failed'), stopped: _('Stopped')
	};
	var rows = [[ _('Status'), labels[st.state] || _('Status unavailable') ]];
	if (st.state === 'connected') {
		if (st.protocol)
			rows.push([ _('Connection'), st.protocol.toUpperCase() ]);
		if (st.node_name && st.node_name.toUpperCase() !== (st.protocol || '').toUpperCase())
			rows.push([ _('Server'), st.node_name ]);
		if (st.colo || st.address)
			rows.push([ _('Exit'), [ flagEmoji(st.country) + (st.colo || ''), st.address ].filter(Boolean).join(' · ') ]);
		if (st.services) {
			var services = [];
			if (st.services.epic) services.push(_('Epic services'));
			if (st.services.epic_islands) services.push(_('Creative maps'));
			if (st.services.discord) services.push('Discord');
			if (st.services.extra) services.push(_('Additional domains'));
			rows.push([ _('Routed services'), services.join(', ') ]);
			rows.push([ _('Selected devices'), String(st.devices) ]);
		}
		if (st.rtt_ms > 0)
			rows.push([ _('Latency'), st.rtt_ms + ' ms' ]);
	}
	if (st.installed)
		rows.push([ 'sing-box', st.system_core ? _('System package') : _('Bundled with fnport') ]);
	return facts(rows);
}

return baseclass.extend({
	page: function(children) {
		if (!document.getElementById('fnport-styles'))
			document.head.appendChild(E('link', {
				id: 'fnport-styles', rel: 'stylesheet', href: L.resource('fnport/ui.css')
			}));
		return E('div', { 'class': 'fnport-page' }, children);
	},
	facts: facts,
	connectionFacts: connectionFacts,
	errorText: errorText,
	flagEmoji: flagEmoji,
	cityName: cityName,
	cityOf: cityOf
});
