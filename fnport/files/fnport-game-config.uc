export function as_list(v) {
	return v == null ? [] : (type(v) == 'array' ? v : [ v ]);
};

export function parse_range(r) {
	let m = match(`${r}`, /^([0-9]{1,5})(-([0-9]{1,5}))?$/);
	if (!m) return null;
	let lo = +m[1], hi = +(m[3] ?? m[1]);
	return (lo >= 1 && hi <= 65535 && lo <= hi) ? [ lo, hi ] : null;
};

function ipv4(a) {
	let m = match(`${a}`, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/);
	return m && +m[1] <= 255 && +m[2] <= 255 && +m[3] <= 255 && +m[4] <= 255;
}

function ip2int(a) {
	let o = map(split(a, '.'), x => +x);
	return ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) & 0xffffffff;
}

export function int2ip(n) {
	return sprintf('%d.%d.%d.%d', (n >> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255);
};

// a game device is an address or a subnet (a virtual machine's host-only network: whatever
// address the PC took there). Wider than /16 is a typo, not a set of game devices
export function device_spec(a) {
	let m = match(`${a}`, /^([0-9.]+)(\/([0-9]{1,2}))?$/);
	if (!m || !ipv4(m[1])) return null;
	let len = m[3] != null ? +m[3] : 32;
	if (len < 16 || len > 32) return null;
	let mask = (0xffffffff << (32 - len)) & 0xffffffff;
	let net = ip2int(m[1]) & mask;
	return { text: len == 32 ? m[1] : `${int2ip(net)}/${len}`, net, mask, len };
};

export function is_device(a, devices) {
	if (!ipv4(a)) return false;
	let n = ip2int(a);
	for (let d in devices)
		if ((n & d.mask) == d.net) return true;
	return false;
};

export function game_port(p, ranges) {
	for (let r in ranges)
		if (p >= r[0] && p <= r[1]) return true;
	return false;
};

const FREEZE_OUT = 60;        // flow counts as frozen: >= this many packets out ...
const FREEZE_IN = 26;         // ... while replies stay at or below this

export function frozen_flow(out, inn) {
	return out >= FREEZE_OUT && inn <= FREEZE_IN;
};
