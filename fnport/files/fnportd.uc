#!/usr/bin/env ucode
// fnportd: assigns "good" source ports to new game UDP flows from selected LAN devices.
// Started by /etc/init.d/fnport with the WAN L3 device as the only argument;
// settings come from /etc/config/fnport.
//
// TSPU freezes a UDP flow to AWS after 25 packets depending on (source port,
// server ip, server port). For each held flow we probe the server's own game
// port with Unreal handshake packets (the server answers them statelessly) from
// several candidate source ports, and map the flow to one that got all replies.
// If the server does not answer handshakes, its QoS echo (UDP 22222) is used.
//
// TSPU does not freeze flows in which it saw a whitelisted SNI. So each probe socket
// and each flow handed to the PC first sends one fake QUIC Initial with such an SNI
// and a TTL that expires after the TSPU, before reaching the server.
//
// Where nothing freezes (probes pass without the fake), fnport stands by: flows pass
// as they are until a frozen one shows up. What it learnt about the network (standby,
// a harmful fake, the fake that works) is kept per network across restarts.

import { as_list, parse_range, device_spec, is_device, game_port, int2ip, frozen_flow } from './fnport-game-config.uc';
import * as socket from 'socket';
import { rand } from 'math';
import { popen, readfile, writefile, rename, mkdir } from 'fs';
import { cursor } from 'uci';
import { record_echo, ECHO_PKTS } from './fnport-echo.uc';
import {
	PROBE_PASS, FROZEN_MIN, EARLY_FROZEN_MIN, summarize_probes, handshake_limit, handshake_limit_track, available_port,
	parse_game_flow, flow_key, observe_flow, repeated_stop, can_remap, record_remap
} from './fnport-udp-policy.uc';

// interface names only: it ends up in a shell command
const WAN_DEV = match(ARGV[0] ?? '', /^[A-Za-z0-9._@-]{1,15}$/) ? ARGV[0] : null;
const uci = cursor();

function cfg(opt, dflt) {
	let v = uci.get('fnport', 'main', opt);
	return (v == null || v == '') ? dflt : v;
}

// numeric option clamped to [lo, hi]; anything else falls back to the default
function num(opt, dflt, lo, hi) {
	let v = cfg(opt, null);
	if (v == null || !match(`${v}`, /^-?[0-9]+$/)) return dflt;
	v = +v;
	return (v < lo || v > hi) ? dflt : v;
}

// the fake is read as root and sent to the network: only our own small files
function load_fake(path) {
	if (!path) return null;
	path = `${path}`;
	if (!match(path, /^\/(usr\/share|etc)\/fnport\/[A-Za-z0-9_-][A-Za-z0-9._-]*$/)) {
		system([ 'logger', '-t', 'fnport', 'whitelist fake rejected: must be a file in /usr/share/fnport or /etc/fnport' ]);
		return null;
	}
	let d = readfile(path, 1501);
	if (d == null || length(d) == 0 || length(d) > 1500) {
		system([ 'logger', '-t', 'fnport', 'whitelist fake rejected: missing, empty or larger than 1500 bytes' ]);
		return null;
	}
	return d;
}

// duplicates would make the interval set refuse the whole element list
let seen_dev = {};
const DEVICES = filter(map(as_list(cfg('device')), device_spec), d => d && !seen_dev[d.text] && (seen_dev[d.text] = true));
const PCS = map(DEVICES, d => d.text);

const PORT_RANGES = filter(map(as_list(cfg('port_range', [ '9000-9999', '15000-15999' ])), parse_range), r => r);
const PAIR_FROM = parse_range(cfg('pair_from', ''));
const PAIR_OFFSET = num('pair_offset', 0, -65535, 65535);
const QOS_PORT = num('qos_port', 22222, 1, 65535);
const GAME_BATCH = num('probe_batch', 2, 1, 12);     // parallel handshake probes per round
const MAX_ROUNDS = num('max_rounds', 8, 1, 16);      // rounds per flow when most ports freeze
const PROBE_BUDGET = num('probe_budget', 24, 4, 120);  // probe sockets per minute, all servers together
const LIMIT_HOLDOFF = 900;                   // seconds to avoid handshake probes after the server limited us
const GOOD_TTL = num('verdict_ttl', 90, 10, 900);  // verdicts drift within ~10-20 min
const PROBE_PKTS = ECHO_PKTS;
const PROBE_IV_MS = 30;       // per-socket spacing; denser bursts get rate-limited by the server
const PROBE_WAIT_MS = 400;
const PORT_MIN = 20000, PORT_RANGE = 40000;
// the first fake is used; the others are spares for when it stops working here
const FAKES = map(filter(map(as_list(cfg('whitelist_fake', null)), p => ({ path: `${p}`, data: load_fake(p) })), f => f.data != null),
	f => ({ name: replace(f.path, /.*\//, ''), data: f.data }));
const FAKE_TTL = num('fake_ttl', 3, 1, 16);  // hops from the router: expires past the TSPU, before the server
const FAKE_GAP_MS = 30;                // let the fake reach the TSPU before the real packets
const FAKE_HOLDOFF = 1800;             // seconds without the fake once it proved harmful here
const MAX_REMAPS = 4;                  // attempts to move one frozen flow to a fresh port
const FAKE_TRIAL = 16;                 // probe sockets with one fake before judging it
const STANDBY = cfg('standby', '1') != '0';
const STANDBY_EVIDENCE = 6;            // probe sockets without the fake, nearly all passing, to stand by
const CONTROL_STREAK = 8;              // passes in a row with the fake before trying once without it
const CONTROL_HOLDOFF = 6 * 3600;      // after a control that froze, do not try again for a while
const STATS_RUN = '/var/run/fnport-stats.json';  // read by the status page
const STATS_SAVED = '/etc/fnport/stats.json';     // flash: written rarely
const MEMORY = '/etc/fnport/memory.json';         // what was learnt per network
const STATS_HOURS = 168;
const VERSION = trim(readfile('/usr/share/fnport/version') ?? 'unknown');

// first packet of the Unreal stateless handshake, as sent by the client
let HANDSHAKE = chr(0x47, 0x1a, 0x20, 0x00, 0x00, 0x70, 0x67, 0xb5, 0x5a, 0x05);
for (let i = 0; i < 28; i++) HANDSHAKE += chr(0);
HANDSHAKE += chr(0x00, 0x90, 0xd6, 0xa2, 0xee, 0x35, 0x36, 0x85, 0x46, 0x10);

let targets = {};             // "ip|port" -> { ts, good: [ports], tried: { port: true }, mode }
let game_probe_off_until = 0; // Epic caps handshake replies per source IP when probed too often
let budget_window = 0, budget_used = 0, budget_warned = false;  // probing too much gets our address punished by the DPI
let last_alive = 0;
let last_check = 0;
let flows = {};               // "pc|cport|ip|sport" -> current conntrack observation and remaps
let fake_off_until = 0;       // some ISPs kill a whole flow once their DPI sees the fake
let fake_idx = 0;             // which of FAKES is in use
let fake_tries = 0, fake_good = 0;  // probe sockets with the current fake and how many passed
let standby = false;          // no freeze on this network: flows pass as they are
let nofake_tries = 0, nofake_good = 0;  // probe sockets without the fake
let pass_streak = 0;          // probe sockets in a row that passed with the fake
let control_after = 0;
let active_ttl = FAKE_TTL;    // current fake TTL, adjusted around FAKE_TTL when DPI reach shifts
let search_after = 0;         // holdoff between adaptive TTL searches
let net_key = null;
let vpn_seen = null, last_vpn_check = 0;  // a VPN spotted on a game device
let stats = { hours: {} }, stats_dirty = true, stats_written = 0, stats_saved = time();
const STARTED = time();

function fake_on() {
	return length(FAKES) > 0 && time() >= fake_off_until && !standby;
}

function qos_batch() {
	return fake_on() ? 4 : 12;  // the fake lets about half of the ports pass
}

function now_ms() {
	let c = clock();
	return c[0] * 1000 + int(c[1] / 1000000);
}

// one fake with a whitelisted SNI on this socket's flow, sent with a short TTL
function send_fake(s, host, dport, ttl_override) {
	if (!fake_on()) return false;
	s.setopt(socket.IPPROTO_IP, socket.IP_TTL, ttl_override ?? active_ttl);
	s.send(FAKES[fake_idx].data, 0, { address: host, port: dport });
	s.setopt(socket.IPPROTO_IP, socket.IP_TTL, 64);
	return true;
}

// fake from our own socket on `port`, then drop the router conntrack entry it left,
// so the PC's flow can be mapped to that very port
function fake_from(port, host, dport) {
	let s = socket.create(socket.AF_INET, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK);
	if (s && s.bind({ address: '0.0.0.0', port: port })) {
		send_fake(s, host, dport);
		socket.poll(FAKE_GAP_MS);
	}
	s?.close();
	system(`conntrack -D -p udp --orig-port-src ${port} --orig-dst ${host} --orig-port-dst ${dport} >/dev/null 2>&1`);
}

function sh(cmd) {
	let p = popen(cmd, 'r');
	if (!p) return '';
	let out = p.read('all');
	p.close();
	return out ?? '';
}

function log(msg) {
	system(['logger', '-t', 'fnport', msg]);
}

function nft(cmds) {
	let p = popen('nft -f - 2>&1', 'w');
	if (!p) return false;
	p.write(join('\n', cmds) + '\n');
	return p.close() == 0;
}

function wan_ip() {
	let m = match(sh('ip -4 -o addr show dev ' + WAN_DEV), /inet ([0-9.]+)/);
	return m ? m[1] : null;
}

function save_json(path, data) {
	if (!writefile(path + '.tmp', sprintf('%J', data))) return false;
	return rename(path + '.tmp', path);
}

// hourly counters for the status page; kept for a week
function stat(name, n) {
	let h = `${int(time() / 3600) * 3600}`;
	if (!stats.hours[h]) stats.hours[h] = {};
	stats.hours[h][name] = (stats.hours[h][name] ?? 0) + (n ?? 1);
	stats_dirty = true;
}

function load_stats() {
	// the RAM copy survives daemon restarts, the flash copy survives reboots
	let s = json(readfile(STATS_RUN) ?? 'null') ?? json(readfile(STATS_SAVED) ?? 'null');
	if (type(s?.hours) == 'object') stats.hours = s.hours;
}

function write_stats(to_flash) {
	let cut = time() - STATS_HOURS * 3600;
	for (let h in keys(stats.hours))
		if (+h < cut) delete stats.hours[h];
	stats.now = {
		version: VERSION, started: STARTED, updated: time(),
		standby, fake: length(FAKES) ? FAKES[fake_idx].name : null,
		ttl: active_ttl,
		fake_off_until: fake_off_until > time() ? fake_off_until : 0,
		probe_off_until: game_probe_off_until > time() ? game_probe_off_until : 0,
		vpn: vpn_seen
	};
	save_json(STATS_RUN, stats);
	stats_dirty = false; stats_written = time();
	if (to_flash) {
		mkdir('/etc/fnport');
		save_json(STATS_SAVED, { hours: stats.hours });
		stats_saved = time();
	}
}

function tick_stats() {
	if (stats_dirty && time() - stats_written >= 60) write_stats(false);
	if (time() - stats_saved >= 6 * 3600) write_stats(true);
}

// the network behind the WAN: its gateway (or PPP peer) and the gateway's MAC
function network_key() {
	let gw = match(sh('ip -4 route show default dev ' + WAN_DEV), /via ([0-9.]+)/)?.[1];
	if (!gw) gw = match(sh('ip -4 addr show dev ' + WAN_DEV), /peer ([0-9.]+)/)?.[1];
	if (!gw) return WAN_DEV;
	let mac = match(sh('ip neigh show ' + gw), /lladdr ([0-9a-f:]+)/)?.[1];
	return mac ? `${gw}|${mac}` : gw;
}

function load_memory() {
	let all = json(readfile(MEMORY) ?? 'null');
	return type(all) == 'object' ? all : {};
}

function remember() {
	let all = load_memory();
	all[net_key] = {
		standby,
		fake: length(FAKES) ? FAKES[fake_idx].name : null,
		ttl: active_ttl,
		config_ttl: FAKE_TTL,
		fake_off_until: fake_off_until > time() ? fake_off_until : 0,
		updated: time()
	};
	// a handful of networks is plenty (a router that moves between home and elsewhere)
	let ks = sort(keys(all), (a, b) => (all[b].updated ?? 0) - (all[a].updated ?? 0));
	for (let i = 8; i < length(ks); i++) delete all[ks[i]];
	mkdir('/etc/fnport');
	save_json(MEMORY, all);
}

function recall() {
	net_key = network_key();
	let m = load_memory()[net_key];
	if (!m) return;
	standby = STANDBY && !!m.standby;
	for (let i = 0; i < length(FAKES); i++)
		if (FAKES[i].name == m.fake) fake_idx = i;
	if (m.config_ttl == FAKE_TTL && +(m.ttl ?? 0) >= 1 && +(m.ttl ?? 0) <= 16)
		active_ttl = +m.ttl;
	if (+(m.fake_off_until ?? 0) > time()) fake_off_until = +m.fake_off_until;
	log(sprintf('this network was seen before:%s fake %s (ttl %d)%s', standby ? ' no freeze, standing by;' : '',
		length(FAKES) ? FAKES[fake_idx].name : 'none', active_ttl, fake_off_until > time() ? ' (off for now)' : ''));
}

function set_standby(on, why) {
	if (standby == on) return;
	standby = on;
	log(on ? `no freeze on this network (${why}): standing by, flows pass as they are`
		: `freeze seen (${why}): standby off`);
	stat(on ? 'standby_on' : 'standby_off');
	remember();
	write_stats(false);
}

// unwrap nft JSON set/map element into [ip, port, port]
function elem_key(e) {
	while (type(e) == 'object' && e.elem != null) e = e.elem;
	if (type(e) == 'object' && e.val != null) e = e.val;
	return (type(e) == 'object' && e.concat != null) ? e.concat : e;
}

function list_elems(kind, name) {
	let j = json(sh(`nft -j list ${kind} ip fnport ${name} 2>/dev/null`) || '{}');
	for (let obj in (j?.nftables ?? []))
		if (obj[kind]?.name == name)
			return obj[kind].elem ?? [];
	return [];
}

// send PROBE_PKTS packets from each source port to host:dport, count replies per port
function probe(host, dport, ports, qos, nofake, ttl_override) {
	let socks = [];
	for (let p in ports) {
		let s = socket.create(socket.AF_INET, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK);
		if (!s) continue;
		if (!s.bind({ address: '0.0.0.0', port: p })) { s.close(); continue; }
		push(socks, { s, p, tag: chr(rand() % 256, rand() % 256), got: 0, echoes: 0, incomplete: false });
	}
	if (!length(socks)) return {};
	let pollset = map(socks, o => [ o.s, socket.POLLIN ]);
	let faked = false;
	for (let o in socks)
		if (!nofake && send_fake(o.s, host, dport, ttl_override)) faked = true;
	if (faked) socket.poll(FAKE_GAP_MS);
	// count only replies from the probed server: the sockets listen on all addresses
	let drain = (sent) => {
		for (let o in socks) {
			let d, from = {};
			while ((d = o.s.recv(2048, 0, from)) != null && length(d) > 0)
				if (from.address == host && from.port == dport) {
					if (qos) o.echoes = record_echo(o.echoes, o.tag, d, sent);
					else o.got++;
				}
		}
	};
	for (let i = 0; i < PROBE_PKTS; i++) {
		for (let o in socks) {
			let pkt = HANDSHAKE;
			if (qos) {
				pkt = o.tag + chr(i >> 8, i & 255);
				for (let j = 0; j < 10; j++) pkt += chr(rand() % 256);
				pkt += chr(0xaa, 0xaa, 0xaa, 0xaa, 0xbb, 0xbb, 0xbb, 0xbb);
			}
			if (o.s.send(pkt, 0, { address: host, port: dport }) != length(pkt))
				o.incomplete = true;
		}
		let end = now_ms() + PROBE_IV_MS;
		while (now_ms() < end) { socket.poll(end - now_ms(), ...pollset); drain(i + 1); }
	}
	let end = now_ms() + PROBE_WAIT_MS;
	while (now_ms() < end) { socket.poll(50, ...pollset); drain(PROBE_PKTS); }
	let res = {};
	for (let o in socks) {
		if (!o.incomplete) res[o.p] = qos ? o.echoes : o.got;
		o.s.close();
	}
	return res;
}

function ttl_candidates(cur, max_ttl) {
	let out = [];
	for (let d in [ -1, 1, -2, 2, -3, -4 ]) {
		let next = cur + d;
		if (next >= 1 && next <= max_ttl)
			push(out, next);
	}
	return out;
}

function search_ttl(ip, dport, t, cur_silent, used) {
	if (time() < search_after)
		return false;
	search_after = time() + 120;
	let cur = active_ttl;
	let max_ttl = FAKE_TTL + 2 > 16 ? 16 : FAKE_TTL + 2;
	let answered = 0;
	for (let ttl in ttl_candidates(cur, max_ttl)) {
		let c = probe_ports(t, 1, used);
		if (!length(c))
			break;
		t.tried[c[0]] = true;
		let r = probe(ip, dport, c, false, false, ttl);
		let got = r[c[0]];
		if (got != null)
			stat('tested', 1);
		if ((got ?? 0) >= PROBE_PASS) {
			stat('good', 1);
			active_ttl = ttl;
			log(sprintf('fake ttl %d -> %d (%s:%d passed at ttl %d, none at ttl %d)', cur, ttl, ip, dport, ttl, cur));
			stat('ttlshift');
			remember();
			push(t.good, c[0]);
			t.source[c[0]] = 'game';
			return true;
		}
		if ((got ?? 0) >= FROZEN_MIN && !answered)
			answered = ttl;
	}
	if (cur_silent && answered > 0) {
		active_ttl = answered;
		log(sprintf('fake ttl %d -> %d (%s:%d answers at ttl %d, silent at ttl %d)', cur, answered, ip, dport, answered, cur));
		stat('ttlshift');
		remember();
	}
	return false;
}

function fresh_ports(t, n, used) {
	let cand = [];
	while (length(cand) < n) {
		let p = PORT_MIN + rand() % PORT_RANGE;
		if (!t.tried[p] && !used?.[p] && !(p in cand)) push(cand, p);
	}
	return cand;
}

// Spend the budget on complete packet trains. Controls that require two
// responding ports only start when both sockets fit.
function probe_ports(t, want, used, require_all) {
	if (time() - budget_window >= 60) { budget_window = time(); budget_used = 0; budget_warned = false; }
	let left = PROBE_BUDGET - budget_used;
	if (left <= 0) {
		if (!budget_warned) log(sprintf('probe budget exhausted (%d/min), no new probes until the next window', PROBE_BUDGET));
		budget_warned = true;
		return [];
	}
	if (require_all && left < want) return [];
	let cand = fresh_ports(t, left < want ? left : want, used);
	budget_used += length(cand);
	return cand;
}

// what probes of a game port tell about the network: does the fake work, is there a freeze at all
function learn(results, with_fake) {
	let tried = 0, good = 0, early = 0;
	for (let got in results) {
		if (got >= PROBE_PASS) { tried++; good++; }
		else if (got >= FROZEN_MIN) tried++;
		else if (got >= EARLY_FROZEN_MIN) early++;
	}
	if (!good && early >= 2 && tried + early == length(results))
		tried += early;
	if (!tried) return;
	if (with_fake) {
		fake_tries += tried; fake_good += good;
		pass_streak = (good == tried) ? pass_streak + good : 0;
		if (fake_tries >= FAKE_TRIAL && fake_good <= 1 && length(FAKES) > 1) {
			let old = FAKES[fake_idx].name;
			fake_idx = (fake_idx + 1) % length(FAKES);
			log(sprintf('fake %s does not work here (%d of %d probes passed), switching to %s',
				old, fake_good, fake_tries, FAKES[fake_idx].name));
			stat('fakeswitch');
			fake_tries = fake_good = 0;
			remember();
		}
		else if (fake_tries >= FAKE_TRIAL * 4) {
			// judge by recent probes only
			fake_tries = int(fake_tries / 2); fake_good = int(fake_good / 2);
		}
	}
	else {
		// one freeze without the fake rules standby out
		if (good < tried) nofake_tries = nofake_good = 0;
		else { nofake_tries += tried; nofake_good += good; }
		if (STANDBY && nofake_tries >= STANDBY_EVIDENCE)
			set_standby(true, sprintf('%d probes without the fake passed', nofake_tries));
	}
}

// make sure we know at least `want` good source ports for ip:dport
function refresh_target(ip, dport, want, used) {
	let key = `${ip}|${dport}`;
	let t = targets[key];
	if (!t || time() - t.ts > GOOD_TTL)
		t = targets[key] = {
			ts: time(),
			good: [],
			source: {},
			tried: {},
			silent_rounds: 0,
			bad_rounds: 0,
			same_count_val: 0,
			same_count_hits: 0,
			answered: false,
			pause_until: 0,
			mode: time() < game_probe_off_until ? (fake_on() ? 'blind' : 'qos') : 'game'
		};
	if (!fake_on()) t.good = filter(t.good, p => t.source[p] != 'untested');
	if (length(t.good) >= want) return t;
	if (t.mode == 'game' && time() < game_probe_off_until)
		t.mode = fake_on() ? 'blind' : 'qos';

	// the server does not answer probes: hand out untested ports. The fake sent before
	// the flow does the work, and a flow that freezes anyway gets remapped.
	if (t.mode == 'blind' && !fake_on())
		t.mode = 'qos';  // untested ports only make sense with the fake
	if (t.mode == 'blind') {
		let cand = fresh_ports(t, want - length(t.good), used);
		for (let p in cand) { t.tried[p] = true; t.source[p] = 'untested'; push(t.good, p); }
		log(sprintf('server %s:%d does not answer probes, untested ports %s', ip, dport, join(' ', cand)));
		return t;
	}

	let qos = (t.mode == 'qos');
	if (!qos && now_ms() < t.pause_until) return t;
	let requested = qos ? qos_batch() : GAME_BATCH;
	let cand = probe_ports(t, requested, used);
	if (!length(cand)) return t;
	let t0 = now_ms();
	let with_fake = fake_on();
	let res = probe(ip, qos ? QOS_PORT : dport, cand, qos);
	let summary = summarize_probes(cand, res, qos);
	let fresh = summary.passing, frozen = summary.frozen, silent = summary.silent;
	for (let p in summary.attempted)
		t.tried[p] = true;
	for (let p in fresh) {
		push(t.good, p);
		t.source[p] = qos ? 'qos' : 'game';
	}
	log(sprintf('probe %s:%d via %s: %d good, %d frozen, %d silent, %d limited, %d socket errors (%dms)',
		ip, dport, qos ? 'qos' : 'game port', length(fresh), frozen, silent, summary.limited, summary.socket_errors, now_ms() - t0));
	stat('tested', length(summary.attempted));
	stat('good', length(fresh));
	if (summary.cutoff > 0)
		log(sprintf('qos echo %s:%d: repeated cutoff after reply %d, passing port beyond cutoff: %s',
			ip, dport, summary.cutoff, summary.prefer_beyond ? 'yes' : 'no'));
	if (!length(summary.attempted)) return t;
	let all_silent = silent == length(summary.attempted);
	if (!qos && !all_silent) t.answered = true;
	if (length(fresh)) t.bad_rounds = t.silent_rounds = 0;
	if (!qos && length(summary.attempted) < requested)
		return t;  // individual verdicts stand; a short round cannot drive game-wide decisions
	if (!qos)
		learn(map(summary.attempted, p => res[p]), with_fake);
	if (!qos && all_silent && t.answered) {
		t.bad_rounds = t.silent_rounds = 0;
		t.pause_until = now_ms() + 1000;
		log(sprintf('game port %s:%d went quiet after answering, pausing handshake probes', ip, dport));
		return t;
	}
	let batch_early_frozen = !qos && !length(fresh) && summary.early_frozen >= 2 &&
		frozen + summary.early_frozen == length(summary.attempted);
	let limit = !qos ? (handshake_limit(summary) ?? handshake_limit_track(t, summary)) : null;
	if (limit != null) {
		if (length(summary.attempted) >= 6 || !fake_on())
			game_probe_off_until = time() + LIMIT_HOLDOFF;
		t.mode = fake_on() ? 'blind' : 'qos';
		t.same_count_val = t.same_count_hits = 0;
		log(sprintf('handshake probes to %s:%d all stopped at %d replies, %s for %d min',
			ip, dport, limit, fake_on() ? 'untested ports' : 'using qos echo', LIMIT_HOLDOFF / 60));
		return refresh_target(ip, dport, want, used);
	}

	// everything passes with the fake: maybe nothing freezes here at all. Two ports without
	// it now and then tell; passing ports are good ports either way
	let cc = !qos && STANDBY && fake_on() && pass_streak >= CONTROL_STREAK && time() >= control_after
		? probe_ports(t, 2, used, true) : [];
	if (length(cc)) {
		pass_streak = 0;
		let r = probe(ip, dport, cc, false, true);
		let vals = map(cc, p => r[p] ?? 0);
		for (let p in cc) {
			t.tried[p] = true;
			if ((r[p] ?? 0) >= PROBE_PASS) {
				push(t.good, p);
				t.source[p] = 'game';
			}
		}
		log(sprintf('control without the fake %s:%d: %s replies', ip, dport, join(', ', vals)));
		if (length(keys(r)) == length(cc)) {
			learn(vals, false);
			if (!standby && length(filter(vals, v => v >= PROBE_PASS)) < length(cc))
				control_after = time() + CONTROL_HOLDOFF;
		}
	}

	// when no port passed two rounds running, check adjacent TTLs (DPI reach can shift over an evening)
	if (!qos && !length(fresh) && fake_on() && (frozen > 0 || batch_early_frozen || all_silent) && ++t.bad_rounds >= 2) {
		if (search_ttl(ip, dport, t, all_silent, used)) {
			t.bad_rounds = 0;
			t.same_count_val = t.same_count_hits = 0;
			return t;
		}
	}

	// no reply at all with the fake: maybe it is the fake that gets the flow killed (some ISPs drop
	// flows once their DPI sees QUIC). Two passing control ports without it are required before disabling the fake.
	let control = !qos && all_silent && fake_on() ? probe_ports(t, 2, used, true) : [];
	if (length(control)) {
		for (let p in control)
			t.tried[p] = true;
		let control_replies = probe(ip, dport, control, false, true);
		let passed = filter(control, p => control_replies[p] >= PROBE_PASS);
		if (length(keys(control_replies)) == length(control))
			learn(map(control, p => control_replies[p]), false);
		// only a port passing without the fake proves the fake is the problem. A freeze without it
		// (20-25 replies) says the fake is needed, and the silence with it was the server's pause
		if (length(passed) == 2) {
			fake_off_until = time() + FAKE_HOLDOFF;
			log(sprintf('whitelist fake breaks flows on this network (%s:%d: no replies with it, %s without), fake off for %d min',
				ip, dport, join(', ', map(passed, p => control_replies[p])), FAKE_HOLDOFF / 60));
			stat('fakeoff');
			remember();
			for (let p in passed) {
				push(t.good, p);
				t.source[p] = 'game';
			}
			return t;
		}
	}

	// server ignores handshakes: fall back to its QoS echo. With the fake a QoS verdict says
	// nothing about the game flow, so retry the game port once, then go blind.
	if (!qos && all_silent) {
		if (!fake_on()) t.mode = 'qos';
		else if (++t.silent_rounds >= 2) t.mode = 'blind';
	}
	else
		t.silent_rounds = 0;

	return t;
}

// move a frozen flow to a fresh source port preceded by the fake. The PC keeps its socket,
// only the address the server sees changes; a frozen flow is lost anyway.
function remap(state, key, early) {
	let flow = state.sample;
	let pc = flow.device, cport = flow.local_port, ip = flow.server, sport = flow.port;
	let wan = wan_ip();
	if (!wan) return false;
	let t = targets[`${ip}|${sport}`];
	if (t && time() - t.ts > GOOD_TTL) t = null;
	let used = { ...state.used }, mapped = false;
	for (let e in list_elems('map', 'assign')) {
		let k = elem_key(e[0]), v = elem_key(e[1]);
		if (k[0] != ip || k[2] != sport) continue;
		used[v[1]] = true;
		if (k[1] == cport) mapped = true;
	}
	let pick = available_port(t, used, fake_on());
	if (pick == null) {
		pick = fresh_ports(t ?? { tried: {} }, 1, used)[0];
		if (t) t.tried[pick] = true;
	}
	fake_from(pick, ip, sport);
	// Another reply may have arrived while choosing and preparing a port.
	let latest = null;
	for (let line in device_conntrack()) {
		let next = parse_game_flow(line);
		if (next && flow_key(next) == key) { latest = next; break; }
	}
	if (!can_remap(state, latest) || (early && !repeated_stop(state, now_ms()))) return null;

	let tuple = `${ip} . ${cport} . ${sport}`;
	let cmds = [];
	if (mapped) push(cmds, `delete element ip fnport assign { ${tuple} }`);
	push(cmds, `add element ip fnport assign { ${tuple} : ${wan} . ${pick} }`);
	push(cmds, `add element ip fnport assigned { ${tuple} }`);
	if (!nft(cmds)) return false;
	// the PC's next packet creates a new conntrack entry, which takes the new mapping
	if (system(`conntrack -D -p udp --orig-src ${pc} --orig-port-src ${cport} --orig-dst ${ip} --orig-port-dst ${sport} >/dev/null 2>&1`) != 0)
		return false;
	log(sprintf('flow %s:%d (pc:%d) remapped -> wan port %d (attempt %d, source %s)',
		ip, sport, cport, pick, state.attempts + 1, t?.source?.[pick] ?? 'untested'));
	stat('remaps');
	return { wan, wan_port: pick };
}

// conntrack lines of the game devices: grep narrows by whole octets, is_device() decides
function device_pattern() {
	return join('|', map(DEVICES, d => d.len == 32 ? `src=${d.text} `
		: 'src=' + join('.', slice(split(int2ip(d.net), '.'), 0, int(d.len / 8))) + '.'));
}

function device_conntrack() {
	return split(sh(`grep -E "${device_pattern()}" /proc/net/nf_conntrack`), '\n');
}

// a VPN on the game device sends the game past fnport: spot one so the status page can say so
const VPN_PORTS = { '51820': 'WireGuard', '2408': 'WARP', '500': 'IPsec', '4500': 'IPsec', '1194': 'OpenVPN', '1701': 'L2TP' };
function check_vpn() {
	if (time() - last_vpn_check < 60) return;
	last_vpn_check = time();
	let found = null;
	for (let line in device_conntrack()) {
		if (index(line, ' udp ') < 0) continue;
		let src = match(line, /src=([0-9.]+)/), dst = match(line, /dst=([0-9.]+)/);
		let dp = match(line, /dport=([0-9]+)/), by = match(line, /bytes=([0-9]+).*bytes=([0-9]+)/);
		// a VPN in use moves megabytes; phones keep an idle IPsec link to the operator for Wi-Fi calls
		if (!src || !dst || !dp || !by || +by[1] + +by[2] < 2000000 || !is_device(src[1], DEVICES)) continue;
		// WARP also runs over QUIC (443) to its own addresses
		let kind = VPN_PORTS[dp[1]] ?? ((dp[1] == '443' && match(dst[1], /^162\.159\.(19[2-9])\./)) ? 'WARP' : null);
		if (kind) { found = { device: src[1], kind }; break; }
	}
	if (sprintf('%J', found) != sprintf('%J', vpn_seen)) {
		vpn_seen = found;
		if (found) log(sprintf('device %s seems to use a VPN (%s): game traffic may bypass fnport', found.device, found.kind));
		stats_dirty = true;
		stats_written = 0;
	}
}

// a mapped flow that froze anyway: stop handing out its port for that target, try another port
function check_frozen() {
	if (time() - last_check < 2) return;
	last_check = time();
	let now = now_ms(), seen = {};
	for (let line in device_conntrack()) {
		let flow = parse_game_flow(line);
		if (!flow || !is_device(flow.device, DEVICES) || !game_port(flow.port, PORT_RANGES)) continue;
		let key = flow_key(flow);
		let state = seen[key] = observe_flow(flows[key], flow, now);
		if (flow.out == null) continue;
		let ip = flow.server, sport = flow.port, wport = flow.wan_port, out = flow.out, inn = flow.in_packets;
		let frozen = frozen_flow(out, inn);
		let early = !frozen && repeated_stop(state, now);
		if (state.handled || (!frozen && !early)) continue;
		set_standby(false, sprintf('%s:%d', ip, sport));
		nofake_tries = nofake_good = 0;
		let next = false;
		if (state.attempts < MAX_REMAPS) {
			next = remap(state, key, early);
			if (next == null) continue;
			state.attempts++;
		}
		state.handled = true;
		let t = targets[`${ip}|${sport}`];
		if (t) {
			t.good = filter(t.good, p => p != wport);
			t.tried[wport] = true;
		}
		if (next && record_remap(state, next, now_ms(), GOOD_TTL * 1000))
			log(sprintf('flow %s:%d stopped after %d replies on two WAN ports', ip, sport, inn));
		log(sprintf('frozen flow %s:%d via wan port %d (out %d, in %d)%s - port dropped',
			ip, sport, wport, out, inn, early ? ', repeated stop' : ''));
		stat('frozen');
	}
	// A successful remap may be between entries when sampled. Keep its cap
	// until the expected WAN port appears or until its verdict expires.
	for (let key in keys(flows))
		if (!seen[key] && now < (flows[key].next?.until ?? 0))
			seen[key] = flows[key];
	flows = seen;
}

function keep_alive() {
	if (time() - last_alive >= 1) {
		// re-adding an existing element does not extend its timeout; replace it atomically
		nft([ 'flush set ip fnport alive', `add element ip fnport alive { ${join(', ', PCS)} }` ]);
		last_alive = time();
	}
}

if (!WAN_DEV || !length(PCS) || !length(PORT_RANGES)) {
	log('nothing to do: no WAN device, devices or port ranges configured');
	exit(0);
}

load_stats();
recall();
// a restart or shutdown keeps the counters: procd stops the daemon with SIGTERM
if (type(signal) == 'function')
	for (let sig in [ 'SIGTERM', 'SIGINT' ])
		signal(sig, () => { write_stats(true); exit(0); });

log(sprintf('started: wan %s, devices %s, whitelist fake %s', WAN_DEV, join(' ', PCS),
	length(FAKES) ? sprintf('%s, ttl %d%s', FAKES[fake_idx].name, active_ttl,
		length(FAKES) > 1 ? sprintf(' (%d spare)', length(FAKES) - 1) : '') : 'off'));
write_stats(false);
while (true) {
	keep_alive();
	check_frozen();
	check_vpn();
	tick_stats();

	let pending = map(list_elems('set', 'pending'), elem_key);
	if (length(pending)) {
		let wan = wan_ip();
		// source ports already handed out per server . server port
		let used = {};
		for (let e in list_elems('map', 'assign')) {
			let k = elem_key(e[0]), v = elem_key(e[1]);
			if (!used[`${k[0]}|${k[2]}`]) used[`${k[0]}|${k[2]}`] = {};
			used[`${k[0]}|${k[2]}`][v[1]] = true;
		}

		for (let f in pending) {
			let ip = f[0], cport = f[1], sport = f[2];
			let key = `${ip}|${sport}`;
			if (!used[key]) used[key] = {};
			let pick = null;
			// asking for one more good port than already used triggers a new probe batch when all are busy
			for (let round = 0; round < MAX_ROUNDS && pick == null && wan && !standby; round++) {
				let previous_ts = targets[key]?.ts;
				let before = length(keys(targets[key]?.tried ?? {}));
				let t = targets[key];
				if (t && time() - t.ts > GOOD_TTL) t = null;
				if (t)
					pick = available_port(t, used[key], fake_on());
				if (pick == null) {
					let busy = length(filter(t?.good ?? [], p => used[key][p]));
					t = refresh_target(ip, sport, busy + 1, used[key]);
					pick = available_port(t, used[key], fake_on());
				}
				keep_alive();
				if (pick == null && (previous_ts == null || t.ts == previous_ts) && length(keys(t.tried)) == before) break;
			}
			let tuple = `${ip} . ${cport} . ${sport}`;
			let cmds = [];
			if (pick != null) {
				used[key][pick] = true;
				// refresh the whitelist for this very tuple: the probe may have been a while ago
				if (fake_on()) fake_from(pick, ip, sport);
				// the probe left a router-originated conntrack entry with the very same tuple
				system(`conntrack -D -p udp --orig-port-src ${pick} --orig-dst ${ip} --orig-port-dst ${sport} >/dev/null 2>&1`);
				push(cmds, `add element ip fnport assign { ${tuple} : ${wan} . ${pick} }`);
				log(sprintf('flow %s:%d (pc:%d) -> wan port %d (source %s)', ip, sport, cport, pick, targets[key]?.source?.[pick] ?? 'untested'));
				stat('flows');
			}
			else if (standby) {
				log(sprintf('flow %s:%d (pc:%d) -> passing as is (standing by)', ip, sport, cport));
				stat('passed');
			}
			else {
				log(sprintf('flow %s:%d (pc:%d) -> no good port, passing as is', ip, sport, cport));
				stat('nogood');
			}
			push(cmds, `add element ip fnport assigned { ${tuple} }`);
			push(cmds, `delete element ip fnport pending { ${tuple} }`);
			nft(cmds);
			keep_alive();

			// Fortnite pairs the match port with the control port by suffix (15062 -> 9062):
			// probe it now so the match connection does not wait for its own probe
			if (pick != null && PAIR_FROM && sport >= PAIR_FROM[0] && sport <= PAIR_FROM[1]) {
				let mport = sport + PAIR_OFFSET;
				let mt = targets[`${ip}|${mport}`];
				if (!mt || time() - mt.ts > GOOD_TTL) {
					refresh_target(ip, mport, 1);
					keep_alive();
				}
			}
		}
	}
	socket.poll(100);
}
