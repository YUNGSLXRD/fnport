'use strict';
'require view';
'require fnport.ui as fp';
'require fs';
'require rpc';
'require poll';
'require ui';
'require dom';

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: [ 'name' ],
	expect: { '': {} }
});

function isRunning(res) {
	try {
		var inst = res.fnport.instances;
		return Object.keys(inst).some(function(k) { return inst[k].running; });
	} catch (e) {
		return false;
	}
}

var RELEASES = 'https://api.github.com/repos/YUNGSLXRD/fnport/releases/latest';

function versionParts(v) {
	var m = String(v || '').match(/^v?(\d+)\.(\d+)\.(\d+)(?:-r?(\d+))?$/);
	return m && m.slice(1).map(function(n) { return Number(n || 0); });
}

function newer(a, b) {
	var x = versionParts(a), y = versionParts(b);
	if (!x || !y) return false;
	for (var i = 0; i < 4; i++)
		if (x[i] != y[i]) return x[i] > y[i];
	return false;
}

function packageVersion(rel) {
	var tag = rel.tag_name.replace(/^v/, ''), best = tag;
	(rel.assets || []).forEach(function(asset) {
		var match = (asset.name || '').match(/^(?:openwrt-)?fnport[-_](\d+\.\d+\.\d+-r\d+)(?:_all\.ipk|\.apk)$/);
		if (match && match[1].split('-')[0] === tag && newer(match[1], best))
			best = match[1];
	});
	return best;
}

// what the user should do, from the service's own state and the last hours of statistics
function hints(running, stats) {
	var out = [], n = (stats && stats.now) || {};
	if (!running || !n.updated)
		return out;
	if (n.vpn)
		out.push(_('Device %s seems to use a VPN (%s): its game traffic may go past fnport. Turn the VPN off while playing.').format(n.vpn.device, n.vpn.kind));
	if (n.fake_off_until)
		out.push(_('The whitelist fake is off until %s: on this network it breaks connections. If connections freeze, run the ISP check.').format(clock(n.fake_off_until)));
	var recent = {}, now = Date.now() / 1000;
	Object.keys((stats && stats.hours) || {}).forEach(function(h) {
		if (+h > now - 3 * 3600)
			sumInto(recent, stats.hours[h]);
	});
	var conns = (recent.flows || 0) + (recent.passed || 0) + (recent.nogood || 0);
	if (conns >= 5 && ((recent.frozen || 0) + (recent.nogood || 0)) * 3 >= conns)
		out.push(_('Many connections froze or found no passing port in the last hours. Run the ISP check: the fake TTL may need a change.'));
	return out;
}

var COLS = [
	[ 'flows', _('Through a passing port') ],
	[ 'passed', _('Passed as is (standby)') ],
	[ 'nogood', _('No passing port') ],
	[ 'frozen', _('Frozen anyway') ],
	[ 'remaps', _('Moved to a new port') ]
];

function pad(n) {
	return (n < 10 ? '0' : '') + n;
}

function clock(ts) {
	var d = new Date(ts * 1000);
	return pad(d.getHours()) + ':' + pad(d.getMinutes());
}

function dayName(d) {
	return '%s.%s'.format(pad(d.getDate()), pad(d.getMonth() + 1));
}

function sumInto(acc, h) {
	Object.keys(h).forEach(function(k) { acc[k] = (acc[k] || 0) + h[k]; });
	return acc;
}

function statsTable(rows, firstTitle) {
	var headers = [ firstTitle ].concat(COLS.map(function(c) { return c[1]; }), [ _('Probed ports passing') ]);
	var body = rows.map(function(row) {
		var v = row[1];
		var values = [ row[0] ].concat(COLS.map(function(c) { return String(v[c[0]] || 0); }));
		values.push(v.tested ? '%d / %d (%d%%)'.format(v.good || 0, v.tested, Math.round(100 * (v.good || 0) / v.tested)) : '–');
		return E('tr', {}, values.map(function(value) { return E('td', {}, [ value ]); }));
	});
	return E('div', { 'class': 'fp-scroll' }, E('table', { 'class': 'fp-table' }, [
		E('thead', {}, E('tr', {}, headers.map(function(title) { return E('th', { scope: 'col' }, [ title ]); }))),
		E('tbody', {}, body)
	]));
}

function renderStats(stats) {
	var hours = (stats && stats.hours) || {};
	var keys = Object.keys(hours).map(Number).sort(function(a, b) { return a - b; });
	if (!keys.length)
		return [ E('p', {}, [ _('No connections yet.') ]) ];

	var days = {}, order = [];
	keys.forEach(function(h) {
		var d = new Date(h * 1000), k = dayName(d);
		if (!days[k]) { days[k] = {}; order.push(k); }
		sumInto(days[k], hours[h]);
	});

	var now = Date.now() / 1000;
	var recent = keys.filter(function(h) { return h > now - 24 * 3600; }).reverse().map(function(h) {
		return [ '%s %s-%s'.format(dayName(new Date(h * 1000)), clock(h), clock(h + 3600)), hours[h] ];
	});

	return [
		E('h3', {}, _('By day (last 7 days)')),
		statsTable(order.reverse().map(function(k) { return [ k, days[k] ]; }), _('Day')),
		E('h3', {}, _('Last 24 hours')),
		statsTable(recent, _('Hour'))
	];
}

function renderNow(running, stats) {
	var n = (stats && stats.now) || {};
	var rows = [
		[ _('Service'), running == null ? _('Status unavailable') : running
			? E('span', { 'style': 'color:green' }, _('running'))
			: E('span', { 'style': 'color:red' }, _('not running')) ]
	];
	if (running && n.updated) {
		rows.push([ _('Mode'), n.standby
			? _('standing by: nothing freezes on this network, connections pass as they are')
			: _('active: probing ports for new connections') ]);
		rows.push([ _('Whitelist fake'), !n.fake ? _('off')
			: (n.fake_off_until ? _('%s, off until %s: it breaks connections on this network').format(n.fake, clock(n.fake_off_until))
				: (n.standby ? _('%s, not needed while standing by').format(n.fake)
					: (n.ttl ? '%s (TTL %d)'.format(n.fake, n.ttl) : n.fake))) ]);
		if (n.probe_off_until)
			rows.push([ _('Handshake probes'), _('paused until %s: the server limits replies to this address').format(clock(n.probe_off_until)) ]);
		rows.push([ _('Version'), '%s, %s %s'.format(n.version, _('started at'), clock(n.started)) ]);
	}
	return fp.facts(rows);
}

function renderFlows(sample) {
	if (!sample || !sample.available)
		return E('p', {}, [ _('Game connection details are unavailable.') ]);
	if (!sample.rows.length)
		return E('p', {}, [ _('No active game connections on the selected devices.') ]);
	var headers = [ _('Server'), _('City by IP'), _('Device'), _('Source port → WAN'), _('Packets ↑ / ↓'), _('State') ];
	var rows = sample.rows.slice().sort(function(a, b) {
		return a.server.localeCompare(b.server) || a.port - b.port || a.device.localeCompare(b.device) || a.local_port - b.local_port;
	}).map(function(f) {
		var city = fp.cityOf(f.server);
		var values = [
			f.server + ':' + f.port, city ? fp.cityName(city) : '–', f.device,
			f.local_port + ' → ' + f.wan_port, f.out == null ? '–' : f.out + ' / ' + f.in_packets,
			f.frozen ? _('Frozen flow') : (f.out == null ? '–' : (f.in_packets ? _('Has replies') : _('Awaiting reply')))
		];
		return E('tr', {}, values.map(function(value, i) {
			return E('td', { 'data-label': headers[i] }, [ value ]);
		}));
	});
	var nodes = [ E('table', { 'class': 'fp-table fp-flows' }, [
		E('thead', {}, E('tr', {}, headers.map(function(title) { return E('th', { scope: 'col' }, [ title ]); }))),
		E('tbody', {}, rows)
	]) ];
	if (sample.total > rows.length)
		nodes.push(E('p', {}, [ _('Showing %d of %d connections.').format(rows.length, sample.total) ]));
	return nodes;
}

return view.extend({
	load: function() {
		var service = L.resolveDefault(callServiceList('fnport').then(isRunning), null);
		return Promise.all([
			service,
			L.resolveDefault(fs.read('/var/run/fnport-stats.json').then(JSON.parse), null),
			service.then(function(running) {
				return running ? L.resolveDefault(fs.exec_direct('/usr/bin/ucode', [ '/usr/share/fnport/fnport-flows.uc' ], 'json'), null) : null;
			}),
			L.resolveDefault(fs.exec_direct('/usr/libexec/fnport-connectionsctl', [ 'overview' ], 'json'), {})
		]);
	},

	// a newer release: offer the installer, the same one the README runs
	renderUpdate: function(stats) {
		var box = E('div', {}), cur = stats && stats.now && stats.now.version;
		if (!cur)
			return box;
		fetch(RELEASES).then(function(r) { return r.json(); }).then(function(rel) {
			if (!rel || !rel.tag_name || !newer(packageVersion(rel), cur))
				return;
			var log = E('pre', { 'style': 'display:none;max-height:12em;overflow:auto' });
			var btn = E('button', { 'class': 'cbi-button cbi-button-apply' }, [ _('Update') ]);
			btn.addEventListener('click', function() {
				if (btn.disabled) return;
				btn.disabled = true;
				var finished = false;
				var finish = function(ok) {
					if (finished) return;
					finished = true;
					btn.disabled = false;
					ui.addNotification(null, E('p', ok ? _('fnport updated. Reload the page to see the new version.') : _('The update failed, see the log below.')), ok ? 'info' : 'danger');
				};
				var status = function() {
					if (finished) return;
					fs.exec('/usr/libexec/fnport-update', [ 'status' ]).then(function(res) {
						if (finished) return;
						var st = JSON.parse(res.stdout || '{}');
						log.textContent = st.log || '';
						var result = (st.log || '').match(/(?:^|\n)exit (\d+)\s*$/);
						if (!st.running && result) {
							finish(result[1] == '0');
							return;
						}
						// Schedule after the response, not while an RPC is in flight.
						window.setTimeout(status, 2000);
					}).catch(function() { finish(false); });
				};
				fs.exec('/usr/libexec/fnport-update', [ 'start' ]).then(function() {
					log.style.display = '';
					status();
				}).catch(function() { finish(false); });
			});

			dom.content(box, E('div', { 'class': 'alert-message notice' }, [
				E('p', {}, [ _('fnport %s is out (installed: %s).').format(packageVersion(rel), cur), ' ',
					E('a', { 'href': rel.html_url, 'target': '_blank', 'rel': 'noopener noreferrer' }, [ _('What is new') ]) ]),
				btn, log
			]));
		}).catch(function() {});
		return box;
	},

	render: function(data) {
		var game = E('div'), tunnel = E('div'), flows = E('div'), history = E('div'), tips = E('div');
		var previous = {};
		function update(key, node, value, render) {
			var serialized = JSON.stringify(value);
			if (previous[key] !== serialized) {
				dom.content(node, render());
				previous[key] = serialized;
			}
		}
		function refresh(d) {
			var running = d[0], stats = d[1], sample = d[2], st = d[3] || {};
			update('service', game, [ running, stats && stats.now ], function() { return renderNow(running, stats); });
			update('tunnel', tunnel, st, function() {
				var items = [ fp.connectionFacts(st) ];
				if (st.error)
					items.push(E('p', {}, [ fp.errorText(st.error) ]));
				return items;
			});
			var current = running ? sample : null;
			update('flows', flows, [ running, current ], function() {
				return running === false ? E('p', {}, [ _('The game service is stopped.') ]) : renderFlows(current);
			});
			update('hours', history, stats && stats.hours, function() { return renderStats(stats); });
			var messages = hints(running, stats);
			update('tips', tips, messages, function() {
				return messages.map(function(t) { return E('p', { 'class': 'alert-message warning' }, [ t ]); });
			});
		}
		refresh(data);
		poll.add(L.bind(function() { return this.load().then(refresh); }, this), 5);

		return fp.page([
			E('h2', {}, [ _('fnport overview') ]),
			this.renderUpdate(data[1]), tips,
			E('div', { 'class': 'fp-summary-grid' }, [
				E('section', { 'class': 'fp-panel' }, [ E('h3', {}, [ 'Fortnite' ]), game ]),
				E('section', { 'class': 'fp-panel' }, [ E('h3', {}, [ 'WARP / VPN' ]), tunnel ])
			]),
			E('section', { 'class': 'fp-panel' }, [ E('h3', {}, [ _('Active game connections') ]), flows ]),
			E('details', { 'class': 'fp-history fp-panel' }, [ E('summary', {}, [ _('Game connection history') ]), history ])
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
