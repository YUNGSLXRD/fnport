import {
	summarize_probes, handshake_limit, handshake_limit_track, available_port, parse_game_flow,
	flow_key, observe_flow, repeated_stop, can_remap, record_remap
} from '../fnport/files/fnport-udp-policy.uc';

let ports = [ 20001, 20002, 20003, 20004, 20005, 20006 ];
let s = summarize_probes(ports, { '20001': 30, '20002': 25, '20003': 3, '20004': 0, '20006': 26 });
assert(length(s.attempted) == 5 && length(s.passing) == 2 && s.frozen == 1 &&
	s.limited == 1 && s.silent == 1 && s.socket_errors == 1, 'handshake classification');
s = summarize_probes(ports, {});
assert(s.silent == 0 && s.socket_errors == 6 && !length(s.attempted), 'local failures counted as silence');

for (let got in [ 0, 12, 25, 30 ]) {
	let replies = {};
	for (let p in ports) replies[p] = got;
	assert(handshake_limit(summarize_probes(ports, replies)) == (got == 25 ? 25 : null),
		'handshake cutoff used without enough evidence');
	replies[ports[0]] = got + 1;
	assert(handshake_limit(summarize_probes(ports, replies)) == null, 'mixed counts triggered handshake holdoff');
}

// Cross-round accumulation for default batch=2.
let trk = { same_count_val: 0, same_count_hits: 0 };
for (let r = 0; r < 2; r++) {
	let p1 = 21001 + r * 2, p2 = 21002 + r * 2;
	let rep = {};
	rep[p1] = 25;
	rep[p2] = 25;
	let batch = summarize_probes([ p1, p2 ], rep);
	assert(handshake_limit_track(trk, batch) == null, 'triggered before 6 cumulative probes');
}
let batch3 = summarize_probes([ 21005, 21006 ], { '21005': 25, '21006': 25 });
assert(handshake_limit_track(trk, batch3) == 25, 'failed to trigger after 6 cumulative identical probes');

let early = summarize_probes([ 21010, 21011 ], { '21010': 12, '21011': 11 });
assert(early.early_frozen == 2 && early.limited == 2 && early.frozen == 0, 'early freeze classification');

function prefix(n) {
	return (1 << n) - 1;
}

for (let cutoff in [ 12, 25, 27, 29 ]) {
	let echoes = { '20001': prefix(cutoff), '20002': prefix(cutoff) };
	s = summarize_probes(ports, echoes, true);
	assert(s.cutoff == cutoff && !s.prefer_beyond && length(s.passing) == (cutoff >= 26 ? 2 : 0),
		'missing positive control changed the pass rule');
	echoes[20003] = prefix(30);
	s = summarize_probes(ports, echoes, true);
	assert(s.cutoff == cutoff && s.prefer_beyond && join(',', s.passing) == '20003',
		'failed to choose a verified port beyond the cutoff');
}
s = summarize_probes(ports, { '20001': prefix(24) | (1 << 29), '20002': prefix(25) }, true);
assert(s.cutoff == 0 && join(',', s.passing) == '20001', 'old allowance for packet loss was lost');
s = summarize_probes(ports, { '20001': prefix(12), '20002': prefix(12) << 18, '20003': prefix(30) }, true);
assert(s.cutoff == 0 && join(',', s.passing) == '20003', 'gaps counted as a cutoff');

let choices = {
	good: [ 20001, 20002, 20003, 20004 ],
	source: { '20001': 'untested', '20002': 'qos', '20003': 'game', '20004': 'game' }
};
assert(available_port(choices, {}, true) == 20003, 'verified port lost to earlier fallback');
let busy = { '20003': true, '20004': true };
assert(available_port(choices, busy, true) == 20002, 'busy game ports prevented echo fallback');
busy[20002] = true;
assert(available_port(choices, busy, true) == 20001 && available_port(choices, busy, false) == null,
	'untested port selected without a fake');

function sample(wan_port, out, in_packets) {
	return { device: '192.0.2.3', local_port: 12345, server: '198.51.100.4', port: 9070,
		wan: '203.0.113.2', wan_port, out, in_packets };
}

function observed_stop(state, p, replies, start) {
	state = observe_flow(state, sample(p, replies, replies), start);
	return observe_flow(state, sample(p, 60, replies), start + 2000);
}

const TTL = 90000;
for (let replies in [ 9, 12, 17, 25, 26 ]) {
	let state = observed_stop(null, 30001, replies, 1000);
	assert(!record_remap(state, sample(30002), 3000, TTL), 'single port established a cutoff');
	state = observed_stop(state, 30002, replies, 5000);
	assert(record_remap(state, sample(30003), 7000, TTL), 'consecutive remaps did not confirm the cutoff');
	state = observe_flow(state, sample(30003, replies, replies), 9000);
	let needed = replies * 2 > 30 ? replies * 2 : 30;
	state = observe_flow(state, sample(30003, needed - 1, replies), 11000);
	assert(!repeated_stop(state, 11000), 'too few sends after the last reply or overall');
	state = observe_flow(state, sample(30003, needed, replies), 13000);
	assert(repeated_stop(state, 13000), 'repeated stop ignored');
	assert(can_remap(state, sample(30003, needed + 1, replies)), 'valid fresh tuple refused');
	assert(!can_remap(state, sample(30003, needed + 1, replies + 1)), 'new reply failed to stop the remap');
	assert(!can_remap(state, sample(30004, needed + 1, replies)), 'different WAN port accepted for remap');
	assert(!can_remap(state, sample(30003, null, null)), 'missing counters accepted for remap');
	assert(!repeated_stop(state, 18001), 'stale outgoing sample counted as active traffic');
	assert(!repeated_stop(state, 7000 + TTL), 'expired verdict still in use');
	state = observe_flow(state, sample(30003, needed, replies), 15000);
	assert(!repeated_stop(state, 15000), 'idle flow mistaken for a repeated stop');
	state = observe_flow(state, sample(30003, needed + 1, replies + 1), 17000);
	assert(!state.stop && !repeated_stop(state, 17000), 'new replies did not clear the learned cutoff');
}

let state = observe_flow(null, sample(30001, 60, 12), 1000);
record_remap(state, sample(30002), 1000, TTL);
assert(!state.stop, 'single snapshot claimed to show sends after the final reply');
state = observed_stop(state, 30002, 12, 3000);
state.attempts = 1;
record_remap(state, sample(30003), 5000, TTL);
state = observed_stop(state, 30003, 16, 7000);
assert(state.attempts == 1, 'expected replacement reset the attempt cap');
assert(!state.stop && !repeated_stop(state, 9000), 'different count inherited the cutoff');
record_remap(state, sample(30004), 9000, TTL);
state = observed_stop(state, 30009, 16, 11000);
assert(!state.stop && state.attempts == 0, 'unexpected mapping inherited the earlier flow');
state = observe_flow(state, sample(30009, 61, 16), 23000);
record_remap(state, sample(30010), 23000, TTL);
assert(!state.stop, 'long sampling gap counted as recent traffic');
state = observed_stop(state, 30010, 0, 25000);
record_remap(state, sample(30011), 27000, TTL);
assert(!state.stop, 'silence established an adaptive cutoff');

state = observed_stop(null, 30001, 12, 1000);
record_remap(state, sample(30002), 3000, TTL);
record_remap(state, sample(30002), 3100, TTL);
assert(!state.stop.confirmed, 'two observations on the same port confirmed a cutoff');
state = observed_stop(state, 30002, 12, 5000);
state.attempts = 2;
assert(record_remap(state, sample(30003), 7000, TTL), 'distinct WAN ports did not confirm a cutoff');
state = observe_flow(state, sample(30003, null, null), 9000);
assert(!state.stop && !state.sending && state.attempts == 2, 'missing accounting kept learned cutoff or reset cap');
state = observe_flow(state, sample(30003, 30, 12), 11000);
assert(!repeated_stop(state, 11000), 'resumed accounting substituted a missing sample');

let line = 'ipv4 2 udp 17 166 src=192.0.2.3 dst=198.51.100.4 sport=12345 dport=9070 packets=60 bytes=1000 ' +
	'src=198.51.100.4 dst=203.0.113.2 sport=9070 dport=30001 packets=12 bytes=100 [ASSURED] mark=0 use=1';
let parsed = parse_game_flow(line);
assert(flow_key(parsed) == '192.0.2.3|12345|198.51.100.4|9070' && parsed.wan_port == 30001 &&
	parsed.out == 60 && parsed.in_packets == 12, 'conntrack directions or tuple were read incorrectly');
parsed = parse_game_flow(replace(line, / packets=[0-9]+ bytes=[0-9]+/g, ''));
assert(parsed && parsed.out == null && parsed.in_packets == null, 'missing accounting mistaken for zero packets');
parsed = parse_game_flow(replace(line, ' packets=12 bytes=100', ''));
assert(parsed && parsed.out == null && parsed.in_packets == null, 'partial accounting mistaken for zero packets');
printf('UDP policy: passed\n');
