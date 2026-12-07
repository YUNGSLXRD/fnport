import { record_echo, echo_count, echo_last, echo_cutoff } from '../fnport/files/fnport-echo.uc';
import { verdict, both_passed, both_answered, all_silent, compare_fake, echo_round, retry_beacon, beacon_baseline, full_series, measured_ttl, select_ttl } from '../fnport/files/fnport-check-policy.uc';
function assert(value,reason){if(!value)die(reason);}
assert(!both_passed([]),'empty control accepted');
assert(!all_silent([]),'empty result treated as silent');
assert(compare_fake([30,30],[])=='unclear','empty fake result judged');
assert(compare_fake([2,0],[0,0])=='unclear','rate-limited baseline blamed on fake');
assert(compare_fake([30,0],[0,0])=='unclear','mixed baseline blamed on fake');
assert(compare_fake([30,30],[30,0])=='unclear','mixed fake result called harmless');
assert(compare_fake([30,30],[30,30])=='harmless','strong success rejected');
assert(compare_fake([30,30],[0,0])=='kills','strong loss of replies missed');
assert(verdict(1023)=='pass'&&!both_passed([1023,1030]),'late packets confused with full answers');
assert(verdict(2027)=='limited'&&!both_passed([2027,2027]),'matching short tail passed');
assert(!both_answered([2027,2027]),'matching short tail accepted as kill control');
assert(!full_series([30,30,2027,2027]),'matching short tail justified a TTL');
let report={ttl:[{ttl:3,replies:[30,30,30,30]}]};
assert(measured_ttl(report,3)&&!measured_ttl(report,4),'unmeasured TTL recommended');
report.recommended_fake='spare';report.spares=[{fake:'spare',ttl:[{ttl:2,replies:[30,30,30,30]}]}];
assert(measured_ttl(report,2)&&!measured_ttl(report,3),'fake provenance lost');
printf('check policy: passed\n');

let tag = 'ab', first = tag + chr(0, 0), last = tag + chr(0, 29);
let mask = record_echo(0, tag, last, 30);
mask = record_echo(mask, tag, first, 30);
mask = record_echo(mask, tag, first, 30);
assert(echo_count(mask) == 2 && echo_last(mask) == 30, 'duplicate or reordered echoes counted incorrectly');
assert(record_echo(mask, tag, 'cd' + chr(0, 3), 30) == mask, 'foreign tag accepted');
assert(record_echo(mask, tag, tag, 30) == mask, 'truncated sequence accepted');
assert(record_echo(mask, tag, tag + chr(0, 30), 30) == mask, 'out-of-range sequence accepted');
assert(record_echo(mask, tag, tag + chr(0, 2), 2) == mask, 'unsent sequence accepted');
let prefix = n => (1 << n) - 1;
assert(echo_cutoff([prefix(12), prefix(12)]) == 12, 'matching early prefix missed');
assert(echo_cutoff([prefix(25), prefix(25)]) == 25, 'matching freeze missed');
assert(echo_cutoff([prefix(30), prefix(30)]) == 0, 'full replies used as a cutoff');
let gap = prefix(30) ^ prefix(5);
assert(echo_cutoff([gap, gap]) == 0, 'internal loss used as a cutoff');
assert(verdict(echo_round([gap, gap]).replies[0]) == 'pass', 'late replies confused with a freeze');
assert(echo_round([gap, gap]).replies[0] == 1025, 'loss marker missing');
assert(echo_round([prefix(27), prefix(27)]).replies[0] == 2027, 'matching late prefix missed');
assert(echo_round([prefix(27), prefix(30)]).replies[0] == 27, 'single short series marked as matching');
printf('numbered QoS echoes: passed\n');

for (let pairs in [
	{ replies: [12,25], baseline: true, fake: false },
	{ replies: [25,0], baseline: true, fake: false },
	{ replies: [12,12], baseline: true, fake: true },
	{ replies: [0,0], baseline: true, fake: true },
	{ replies: [2027,2027], baseline: true, fake: false },
	{ replies: [25,25], baseline: false, fake: false },
	{ replies: [30,25], baseline: false, fake: false },
	{ replies: [12,1025], baseline: false, fake: false },
	{ replies: [], baseline: false, fake: false }
]) {
	assert(retry_beacon(pairs.replies, true) == pairs.baseline, 'wrong baseline retry');
	assert(retry_beacon(pairs.replies, false) == pairs.fake, 'wrong fake retry');
}
let clean = { replies: [30,30] }, mute = { replies: [0,0], fast_replies: [0,0] };
let freeze = { replies: [25,25], fast_replies: [12,25] }, failed = { replies: [] };
for (let fixture in [
	{ controls: [mute,mute,clean], verdict: 'unclear', index: -1 },
	{ controls: [clean,clean,mute], verdict: 'unclear', index: -1 },
	{ controls: [mute,mute,mute], verdict: 'no_reply', index: -1 },
	{ controls: [clean,clean,clean], verdict: 'no_freeze', index: 0 },
	{ controls: [{ replies: [1025,1025] },clean], verdict: 'no_freeze', index: 1 },
	{ controls: [clean,freeze,mute], verdict: 'freeze', index: 1 },
	{ controls: [mute,failed], verdict: 'unclear', index: -1 },
	{ controls: [{ replies: [12,25] }], verdict: 'unclear', index: -1 },
	{ controls: [{ replies: [0,25] }], verdict: 'unclear', index: -1 },
	{ controls: [{ replies: [30,30], fast_replies: [12,25] }], verdict: 'unclear', index: -1 },
	{ controls: [{ replies: [0,0], fast_replies: [12,25] }], verdict: 'unclear', index: -1 },
	{ controls: [{ replies: [30,30], fast_replies: [2027,2027] }], verdict: 'unclear', index: -1 }
]) {
	let baseline = beacon_baseline(fixture.controls);
	assert(baseline.verdict == fixture.verdict && baseline.index == fixture.index, 'unexpected multi-city baseline');
}
printf('baseline retry and coverage: passed\n');

let calls=[];
let mixed={};
let v=select_ttl(2,8,3,true,mixed,(ttl)=>{push(calls,ttl);if(ttl!=3)die('Mixed current TTL changed');return [30,25];});
assert(v=='fake_partial'&&mixed.recommended_ttl==null&&length(calls)==2,'Mixed recommendation');
let confirmed={};
v=select_ttl(2,3,3,true,confirmed,(ttl)=>ttl==3?[25,25]:[30,30]);
assert(v=='fake_works'&&confirmed.recommended_ttl==2&&measured_ttl(confirmed,2),'Confirmed candidate rejected');
assert(!measured_ttl({ttl:[{ttl:2,replies:[30,30]}]},2),'Single round applied');
let short_tail = {};
v = select_ttl(2, 3, 3, true, short_tail, () => [2027,2027]);
assert(v == 'fake_fails' && !short_tail.recommended_ttl, 'matching short tail recommended a TTL');
printf('TTL selection: passed\n');
