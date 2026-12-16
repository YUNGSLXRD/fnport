import { echo_count, echo_last, echo_cutoff, ECHO_PKTS } from './fnport-echo.uc';

export const PROBE_PASS = 26;
export const FROZEN_MIN = 20;
export const EARLY_FROZEN_MIN = 8;
const FLOW_WATCH_MS = 2000;
const MAX_SAMPLE_GAP_MS = 5000;

export function summarize_probes(ports, replies, qos) {
	let summary = {
		attempted: [], passing: [], frozen: 0, early_frozen: 0, limited: 0, silent: 0,
		socket_errors: 0, counts: {}, cutoff: 0, prefer_beyond: false
	};
	if (qos) {
		let echoes = filter(map(ports, p => replies[p]), r => r != null);
		summary.cutoff = echo_cutoff(echoes);
		summary.prefer_beyond = summary.cutoff > 0 &&
			length(filter(echoes, mask => echo_count(mask) >= PROBE_PASS && echo_last(mask) > summary.cutoff)) > 0;
	}
	for (let p in ports) {
		let reply = replies[p];
		if (reply == null) {
			summary.socket_errors++;
			continue;
		}
		let got = qos ? echo_count(reply) : reply;
		let last = qos ? echo_last(reply) : 0;
		push(summary.attempted, p);
		summary.counts[got] = true;
		if (summary.prefer_beyond ? got >= PROBE_PASS && last > summary.cutoff
			: got >= PROBE_PASS || (qos && got >= FROZEN_MIN && last >= PROBE_PASS))
			push(summary.passing, p);
		else if (got == 0)
			summary.silent++;
		else if (qos && last > got && last >= PROBE_PASS)
			summary.limited++;
		else if (got >= FROZEN_MIN || (summary.cutoff > 0 && got == summary.cutoff && last == got))
			summary.frozen++;
		else {
			summary.limited++;
			if (!qos && got >= EARLY_FROZEN_MIN)
				summary.early_frozen++;
		}
	}
	return summary;
};

// Silence, losses and incomplete local probes provide no evidence for a holdoff.
export function handshake_limit(summary) {
	let counts = keys(summary.counts);
	return length(summary.attempted) >= 6 && summary.frozen == length(summary.attempted) &&
		length(counts) == 1 ? +counts[0] : null;
};

// Accumulate identical frozen reply counts across consecutive rounds (default batch is 2).
export function handshake_limit_track(target, summary) {
	let counts = keys(summary.counts);
	if (length(summary.attempted) > 0 && !length(summary.passing) &&
		summary.frozen == length(summary.attempted) && length(counts) == 1) {
		let val = +counts[0];
		if (target.same_count_val == val)
			target.same_count_hits += length(summary.attempted);
		else {
			target.same_count_val = val;
			target.same_count_hits = length(summary.attempted);
		}
		return target.same_count_hits >= 6 ? val : null;
	}
	target.same_count_val = 0;
	target.same_count_hits = 0;
	return null;
};

const PORT_RANK = { game: 1, qos: 2, untested: 3 };

export function available_port(target, used, allow_untested) {
	let pick = null, best = 4;
	for (let port in (target?.good ?? [])) {
		let source = target.source[port];
		let rank = PORT_RANK[source] ?? PORT_RANK.untested;
		if (used[port] || rank >= best || (rank == PORT_RANK.untested && !allow_untested)) continue;
		pick = port;
		best = rank;
		if (rank == PORT_RANK.game) break;
	}
	return pick;
};

export function parse_game_flow(line) {
	if (index(line, ' udp ') < 0) return null;
	let tuple = match(line, /src=([0-9.]+) dst=([0-9.]+) sport=([0-9]+) dport=([0-9]+) .*src=[0-9.]+ dst=([0-9.]+) sport=[0-9]+ dport=([0-9]+)/);
	if (!tuple) return null;
	let packets = match(line, /packets=([0-9]+).*packets=([0-9]+)/);
	return {
		device: tuple[1], server: tuple[2], local_port: +tuple[3], port: +tuple[4],
		wan: tuple[5], wan_port: +tuple[6],
		out: packets ? +packets[1] : null, in_packets: packets ? +packets[2] : null
	};
};

export function flow_key(flow) {
	return `${flow.device}|${flow.local_port}|${flow.server}|${flow.port}`;
};

function same_port(a, b) {
	return a.wan == b.wan && a.wan_port == b.wan_port;
}

// Conntrack exposes sampled counters. Use the first sample at an unchanged
// reply count as a conservative lower bound on sends since the last reply.
export function observe_flow(state, flow, now) {
	let prev = state?.sample;
	let accounted = flow.out != null && flow.in_packets != null;
	let previously_accounted = prev && prev.out != null && prev.in_packets != null;
	let same = prev && same_port(prev, flow) &&
		(!accounted || !previously_accounted || (flow.out >= prev.out && flow.in_packets >= prev.in_packets));
	let remapped = state?.next && same_port(state.next, flow) && now < state.next.until;
	if (!same && !remapped)
		state = { attempts: 0, used: {}, handled: false };
	if (!same) {
		state.handled = false;
		state.next = null;
	}
	let contiguous = same && accounted && previously_accounted && now - state.sampled_at <= MAX_SAMPLE_GAP_MS;
	if (!contiguous || flow.in_packets != prev.in_packets) {
		state.quiet_since = now;
		state.out_at_reply = flow.out;
	}
	if (state.stop && (!accounted || now >= state.stop.until || flow.in_packets > state.stop.replies))
		state.stop = null;
	state.sending = contiguous && flow.out > prev.out;
	state.used[flow.wan_port] = true;
	state.sample = flow;
	state.sampled_at = now;
	return state;
};

function waiting_for_replies(state, now) {
	let flow = state.sample;
	return flow.in_packets > 0 && state.sending && now - state.quiet_since >= FLOW_WATCH_MS &&
		now - state.sampled_at <= MAX_SAMPLE_GAP_MS &&
		flow.out - state.out_at_reply >= flow.in_packets;
}

export function repeated_stop(state, now) {
	let stop = state.stop, flow = state.sample;
	return stop?.confirmed && now < stop.until && flow.wan_port != stop.port &&
		flow.in_packets == stop.replies && flow.out >= ECHO_PKTS &&
		flow.out >= 2 * flow.in_packets && waiting_for_replies(state, now);
};

// Revalidate immediately before deleting the old tuple. Hand a failed
// remap back to the existing policy without using it as evidence.
export function can_remap(state, flow) {
	let prev = state.sample;
	return flow && flow.out != null && flow.in_packets != null && same_port(prev, flow) &&
		flow.out >= prev.out && flow.in_packets == prev.in_packets;
};

export function record_remap(state, next, now, ttl) {
	let flow = state.sample, prev = state.stop;
	let evidence = waiting_for_replies(state, now) && flow.in_packets <= PROBE_PASS;
	let repeated = evidence && prev?.replies == flow.in_packets && prev.port != flow.wan_port && now < prev.until;
	state.stop = evidence
		? { replies: flow.in_packets, port: flow.wan_port, until: now + ttl, confirmed: repeated }
		: null;
	state.next = { ...next, until: now + ttl };
	return repeated && !prev.confirmed;
};
