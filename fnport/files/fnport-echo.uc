// Epic's QoS echo returns the two-byte tag and zero-based request number.
export const ECHO_PKTS = 30;

export function record_echo(mask, tag, data, sent) {
	if (length(data) < 4 || substr(data, 0, 2) != tag)
		return mask;
	let sequence = (ord(data, 2) << 8) | ord(data, 3);
	if (sequence >= ECHO_PKTS || sequence >= (sent ?? ECHO_PKTS))
		return mask;
	return mask | (1 << sequence);
};

export function echo_count(mask) {
	let count = 0;
	while (mask) {
		mask = mask & (mask - 1);
		count++;
	}
	return count;
};

export function echo_last(mask) {
	let last = 0;
	while (mask) {
		mask = mask >> 1;
		last++;
	}
	return last;
};

// Two sockets must answer the same exact prefix. A full set gives no cutoff.
export function echo_cutoff(masks) {
	let seen = {}, cutoff = 0;
	for (let mask in masks) {
		let last = echo_last(mask);
		if (!last || last == ECHO_PKTS || echo_count(mask) != last)
			continue;
		if (seen[last] && last > cutoff)
			cutoff = last;
		seen[last] = true;
	}
	return cutoff;
};
