'use strict';
'require view';
'require fs';
'require poll';
'require dom';
'require fnport.ui as fp';

// logread -e is a substring filter. Only display messages from our own services.
var LINE = /^\w{3} (\w{3} +\d+ [\d:]+) \d{4} [\w.]+ (fnport(?:-connections)?)(?:\[\d+\])?: (.*)$/;

function entries(text) {
	var rows = [];
	text.split('\n').forEach(function(line) {
		var m = LINE.exec(line);
		if (m)
			rows.push({ time: m[1], source: m[2], message: m[3] });
	});
	return rows;
}

function eventMessage(row) {
	if (row.source !== 'fnport-connections')
		return row.message;
	var m = /^action (register|subscription|install) (done|failed)(?:: ([a-z_0-9]+))?$/.exec(row.message);
	if (m) {
		var action = { register: _('WARP key'), subscription: _('Subscription'), install: _('Components') }[m[1]];
		return action + ': ' + (m[2] === 'done' ? _('Done') : fp.errorText(m[3]));
	}
	if (row.message.charAt(0) === '{') {
		try {
			var code = JSON.parse(row.message).error;
			if (typeof code === 'string')
				return fp.errorText(code);
		} catch (e) { /* Other service messages are plain text. */ }
	}
	return row.message;
}

return view.extend({
	load: function() {
		return L.resolveDefault(fs.exec_direct('/sbin/logread', [ '-e', 'fnport' ]), null);
	},

	render: function(data) {
		var rows, shown, previous;
		var list = E('div');
		var select = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Event source') }, [
			E('option', { value: '' }, [ _('All events') ]),
			E('option', { value: 'fnport' }, [ 'Fortnite' ]),
			E('option', { value: 'fnport-connections' }, [ 'WARP / VPN' ])
		]);
		var download = E('button', { type: 'button', 'class': 'cbi-button' }, [ _('Download log') ]);
		function draw() {
			shown = (rows || []).filter(function(r) { return !select.value || r.source === select.value; }).slice(-200);
			download.disabled = !shown.length;
			if (!shown.length) {
				dom.content(list, E('p', {}, [ rows ? _('No events from this source yet.') : _('Could not read the system log.') ]));
				return;
			}
			dom.content(list, E('ol', { 'class': 'fp-log' }, shown.slice().reverse().map(function(r) {
				return E('li', {}, [
					E('span', {}, [ r.time ]), E('strong', {}, [ r.source === 'fnport' ? 'Fortnite' : 'WARP / VPN' ]),
					E('span', {}, [ eventMessage(r) ])
				]);
			})));
		}
		function refresh(text) {
			if (text === previous) return;
			previous = text;
			rows = text == null ? null : entries(text);
			draw();
		}
		select.addEventListener('change', draw);
		download.addEventListener('click', function() {
			var text = shown.map(function(r) { return r.time + ' ' + r.source + ': ' + r.message; }).join('\n') + '\n';
			var url = URL.createObjectURL(new Blob([ text ], { type: 'text/plain;charset=utf-8' }));
			var link = E('a', { href: url, download: 'fnport.log' });
			link.click();
			window.setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
		});
		refresh(data);
		poll.add(L.bind(function() { return this.load().then(refresh); }, this), 5);
		return fp.page([
			E('h2', {}, [ _('fnport log') ]),
			E('div', { 'class': 'fp-log-tools' }, [ select, download ]), list
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
