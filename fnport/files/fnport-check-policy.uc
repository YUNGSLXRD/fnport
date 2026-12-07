// Pure policy shared by the checker and offline regression tests.

import { echo_count, echo_last, echo_cutoff } from './fnport-echo.uc';

const PASS_MIN = 26, FROZEN_MIN = 20;
const LOSSY = 1000, SHORT_TAIL = 2000;

function is_short_tail(r) {
	return r >= SHORT_TAIL;
};

export function raw(r) {
	return r % LOSSY;
};

function passed(r) {
	return !is_short_tail(r) && raw(r) >= PASS_MIN;
};

export function verdict(r) {
	if (is_short_tail(r))
		return 'limited';
	if (r >= LOSSY || passed(r))
		return 'pass';
	return r >= FROZEN_MIN ? 'frozen' : (r > 0 ? 'limited' : 'silent');
};

export function count(replies, what) {
	let n = 0;
	for (let r in replies ?? [])
		if (verdict(r) == what)
			n++;
	return n;
};

export function echo_round(masks) {
	let cutoff = echo_cutoff(masks);
	let replies = map(masks, (mask) => {
		let got = echo_count(mask), last = echo_last(mask);
		if (cutoff >= PASS_MIN && got >= PASS_MIN && last <= cutoff)
			return got + SHORT_TAIL;
		if (got >= FROZEN_MIN && got < PASS_MIN && last >= PASS_MIN)
			return got + LOSSY;
		return got;
	});
	return { replies, cutoff };
};

export function both_passed(replies) {
	return length(replies ?? []) == 2 && passed(replies[0]) && passed(replies[1]);
};

export function both_answered(replies) {
	return length(replies ?? []) == 2 && count(replies, 'limited') + count(replies, 'silent') == 0;
};

export function all_silent(replies) {
	return length(replies ?? []) == 2 && count(replies, 'silent') == 2;
};

// Allow at most one slow repeat per round. Mixed baseline 12/25 or 0/25 needs one
// too, but a fake/TTL probe keeps its previous repeat rule.
export function retry_beacon(replies, baseline) {
	if (length(replies) != 2)
		return false;
	if (is_short_tail(replies[0]) || is_short_tail(replies[1]))
		return baseline;
	let frozen = count(replies, 'frozen'), decisive = frozen + count(replies, 'pass');
	return decisive == 0 || (baseline && decisive == 1 && frozen == 1);
};

function baseline_unclear(replies, fast) {
	if (length(replies) != 2 || count(replies, 'limited') > 0)
		return true;
	let silent = count(replies, 'silent');
	if (silent == 1)
		return true;
	if (silent == 2)
		return count(fast, 'silent') < length(fast);
	return count(fast, 'frozen') > 0 && count(replies, 'frozen') == 0;
};

// A freeze in one city is useful evidence. A clean path requires results
// from every tested city before comparing the fake or recommending a TTL.
export function beacon_baseline(controls) {
	let best = -1, worst = -1, frozen = 0, unclear = false, silent = false;
	for (let i = 0; i < length(controls); i++) {
		let replies = controls[i].replies, fast = controls[i].fast_replies ?? [];
		let freezes = both_answered(replies) ? count(replies, 'frozen') : 0;
		if (freezes > frozen) {
			frozen = freezes;
			worst = i;
		}
		if (baseline_unclear(replies, fast) || length(filter(fast, is_short_tail)) > 0)
			unclear = true;
		if (all_silent(replies)) {
			silent = true;
			continue;
		}
		if (best < 0 || (!both_passed(controls[best].replies) && both_passed(replies)))
			best = i;
	}
	if (frozen > 0)
		return { verdict: 'freeze', index: worst };
	if (best < 0 && !unclear)
		return { verdict: 'no_reply', index: -1 };
	if (unclear || silent)
		return { verdict: 'unclear', index: -1 };
	return { verdict: 'no_freeze', index: best };
};

export function compare_fake(control, with_fake) {
	if (!both_passed(control) || length(with_fake ?? []) != 2)
		return 'unclear';
	if (all_silent(with_fake))
		return 'kills';
	if (both_passed(with_fake))
		return 'harmless';
	return 'unclear';
};

export function full_series(replies) {
	if (length(replies ?? []) != 4)
		return false;
	for (let n in replies)
		if (!passed(n))
			return false;
	return true;
};

export function measured_ttl(st, ttl) {
	let steps = st.ttl ?? [];
	if (st.recommended_fake) {
		let scans = filter(st.spares ?? [], s => s.fake == st.recommended_fake);
		steps = scans[0]?.ttl ?? [];
	}
	return length(filter(steps, e => e.ttl == ttl && full_series(e.replies))) > 0;
};

export function select_ttl(lo, hi, current, preserve, result, probe) {
	result.ttl = [];
	delete result.recommended_ttl;
	delete result.works_from;
	delete result.partial_ttl;
	delete result.kill_control;

	let order = [];
	if (current >= 1 && current <= 16)
		push(order, current);
	for (let t = lo; t <= hi; t++)
		if (t != current)
			push(order, t);

	let partial = 0, previous = 0, silent_run = 0, attempted = 0;
	for (let ttl in order) {
		let first = probe(ttl), all = [ ...first ];
		if (length(first) == 2 && (ttl == current || count(first, 'pass') > 0))
			all = [ ...all, ...probe(ttl) ];
		push(result.ttl, { ttl, replies: all });
		attempted += length(all);

		if (full_series(all)) {
			result.works_from = ttl;
			result.recommended_ttl = ttl;
			return 'fake_works';
		}
		if (count(all, 'pass') > 0) {
			if (!partial)
				partial = ttl;
			if (ttl == current && preserve) {
				result.partial_ttl = ttl;
				return 'fake_partial';
			}
		}

		let silent = length(all) >= 2 && count(all, 'silent') == length(all);
		silent_run = silent ? (ttl == previous + 1 ? silent_run + 1 : 1) : 0;
		previous = ttl;

		if (silent_run >= 2) {
			result.kill_control = probe(0);
			if (partial) {
				result.partial_ttl = partial;
				return 'fake_partial';
			}
			if (both_answered(result.kill_control)) {
				result.fake_kills_from = ttl - 1;
				return 'fake_kills';
			}
			return 'unclear';
		}
	}

	if (partial) {
		result.partial_ttl = partial;
		return 'fake_partial';
	}
	return attempted ? 'fake_fails' : 'unclear';
};
