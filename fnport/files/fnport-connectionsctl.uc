#!/usr/bin/env ucode
import { readfile, readlink, access, writefile, mkdir, chmod, rmdir } from 'fs';

const RUN = '/var/run/fnport-connections';
const ACTION = '/usr/libexec/fnport-connections-action';
const SUB_PUBLIC = '/etc/fnport/connections/subscription-public.json';

function state(file_path) {
	try {
		return json(readfile(file_path) ?? 'null');
	}
	catch (e) {
		return null;
	}
}

function alive(pid) {
	return pid > 1 && access(`/proc/${pid}/stat`);
}

let cmd = ARGV[0];
if (cmd == 'status' || cmd == 'overview') {
	let s = state(RUN + '/status.json') ?? { state: 'stopped' };
	let daemon = +(readfile(RUN + '/daemon.pid') ?? 0);
	if (s.state in [ 'connected', 'starting', 'selecting_exit' ] && !alive(daemon)) {
		s.state = 'failed';
		s.error = 'helper_stopped';
	}
	// Only explicit public fields. Profiles, URLs, and raw process output never reach the UI.
	let result = {
		state: s.state,
		protocol: s.protocol,
		node_name: s.node_name,
		error: s.error,
		colo: s.colo,
		country: s.country,
		address: s.address,
		rtt_ms: s.rtt_ms,
		updated: s.updated
	};
	if (cmd == 'status') {
		let a = state(RUN + '/action.json');
		let sub = state(SUB_PUBLIC);
		let pid = +(readfile(RUN + '/action.pid') ?? 0);
		if (a?.state == 'running' && !alive(pid) && time() - (a.started ?? 0) > 10)
			a = { state: 'failed', error: 'action_stopped' };
		result.installed = access('/usr/libexec/fnport-connections-helper') && access('/usr/lib/fnport-connections/sing-box');
		result.update_components = result.installed &&
			trim(readfile('/usr/lib/fnport-connections/helper-version') ?? '') != trim(readfile('/usr/share/fnport/version') ?? '');
		result.system_core = !!readlink('/usr/lib/fnport-connections/sing-box');
		result.key_ready = access('/etc/fnport/connections/warp.json');
		result.subscription = sub?.present ? sub : null;
		result.action = a;
	}
	else if (s.state == 'connected') {
		let config = state(RUN + '/config.json');
		if (config) {
			result.services = { epic: !!config.epic, epic_islands: !!config.epic_islands, discord: !!config.discord, extra: length(config.domains ?? []) };
			result.devices = length(config.devices ?? []);
		}
	}
	printf('%J\n', result);
}
else if (cmd == 'install' || cmd == 'register' || cmd == 'subscription') {
	mkdir(RUN, 0700);
	chmod(RUN, 0700);
	let pid = +(readfile(RUN + '/action.pid') ?? 0);
	let previous = state(RUN + '/action.json');
	if (!alive(pid) && time() - (previous?.started ?? 0) > 10)
		rmdir(RUN + '/action.lock');
	if (alive(pid) || !mkdir(RUN + '/action.lock', 0700)) {
		printf('%J\n', { error: 'action_running' });
		exit(1);
	}
	writefile(RUN + '/action.json', sprintf('%J', { state: 'running', action: cmd, started: time() }));
	if (system([ 'start-stop-daemon', '-S', '-b', '-x', ACTION, '--', cmd ]) != 0) {
		writefile(RUN + '/action.json', sprintf('%J', { state: 'failed', error: 'action_start_failed' }));
		rmdir(RUN + '/action.lock');
		printf('%J\n', { error: 'action_start_failed' });
		exit(1);
	}
	printf('%J\n', { started: true });
}
else {
	printf('%J\n', { error: 'invalid_command' });
	exit(2);
}
