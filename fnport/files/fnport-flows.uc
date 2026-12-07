// Read once when LuCI polls the overview. Only return UDP tuples of game devices.
import { open } from 'fs';
import { cursor } from 'uci';
import { as_list, parse_range, device_spec, is_device, game_port, frozen_flow } from './fnport-game-config.uc';
import { parse_game_flow } from './fnport-udp-policy.uc';

let uci = cursor();
let devices = filter(map(as_list(uci.get('fnport', 'main', 'device')), device_spec), d => d != null);
let ranges = filter(map(as_list(uci.get('fnport', 'main', 'port_range') || [ '9000-9999', '15000-15999' ]), parse_range), r => r != null);
let ct = open('/proc/net/nf_conntrack', 'r');
let rows = [], total = 0;
if (ct && length(devices) && length(ranges)) {
	let line;
	while ((line = ct.read('line')) != null && length(line)) {
		let flow = parse_game_flow(line);
		if (!flow || !game_port(flow.port, ranges) || !is_device(flow.device, devices)) continue;
		total++;
		if (length(rows) >= 64) continue;
		delete flow.wan;
		flow.frozen = flow.out != null ? frozen_flow(flow.out, flow.in_packets) : null;
		push(rows, flow);
	}
}
ct?.close();
printf('%J\n', { available: !!ct, rows, total });
