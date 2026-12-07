package main

import (
	"strings"
	"testing"

	"github.com/YUNGSLXRD/fnport/windows/internal/qos"
)

func TestBeaconMixedBaseline(t *testing.T) {
	for _, tc := range []struct {
		replies          []int
		retry, retryFake bool
		freezes          int
	}{
		{[]int{12, 12}, true, true, 0},
		{[]int{12, 25}, true, false, 0},
		{[]int{25, 12}, true, false, 0},
		{[]int{25, 0}, true, false, 0},
		{[]int{0, 0}, true, true, 0},
		{[]int{25, 25}, false, false, 2},
		{[]int{30, 25}, false, false, 1},
		{[]int{30, 30}, false, false, 0},
		{[]int{12, 25 + qos.Lossy}, false, false, 0},
		{nil, false, false, 0},
	} {
		if retryBeacon(tc.replies, true) != tc.retry || retryBeacon(tc.replies, false) != tc.retryFake ||
			baselineFreezes(tc.replies) != tc.freezes {
			t.Fatalf("unexpected decision for %v", tc.replies)
		}
	}
}

func TestBeaconShortSeriesPatterns(t *testing.T) {
	const first12 qos.Echoes = 1<<12 - 1
	short := qos.Round{first12, first12 << 18}
	got := fmtReplies(short)
	for _, want := range []string{"только первые 12", "до №30 с пропусками"} {
		if !strings.Contains(got, want) {
			t.Fatal("missing pattern", got)
		}
	}
	if bothBeaconProbesPassed(short.Results()) || fullCheckTTL([]int{12, 25, 30, 30}) {
		t.Fatal("sparse replies cannot justify changing settings")
	}
}

func TestBeaconContradictoryRepeat(t *testing.T) {
	fast := []int{12, 25}
	for _, slow := range [][]int{nil, {0, 0}, {12, 25}, {30, 30}} {
		if !baselineUnclear(slow, fast) || baselineFreezes(slow) != 0 {
			t.Fatal("mixed result decided a baseline", slow)
		}
	}
	if baselineUnclear([]int{25, 25}, fast) || baselineUnclear([]int{30, 30}, nil) ||
		baselineUnclear([]int{0, 0}, []int{0, 0}) {
		t.Fatal("consistent baseline rejected")
	}
}

func TestMeasuredBeaconCutoff(t *testing.T) {
	for _, n := range []int{12, 17, 25, 27, 29} {
		prefix := qos.Echoes(1<<n - 1)
		r := qos.Round{prefix, prefix}
		c := cityReplies{Fast: r, Round: r}
		if c.cutoff() != n || bothBeaconProbesPassed(r.Results()) || fullCheckTTL(append(r.Results(), r.Results()...)) {
			t.Fatal("repeated cutoff counted as a good path", n)
		}
		if n >= qos.PassMin && (!retryBeacon(r.Results(), true) || retryBeacon(r.Results(), false)) {
			t.Fatal("wrong late-cutoff repeat policy", n)
		}
		c.Round = qos.Round{1<<30 - 1, 1<<30 - 1}
		if c.cutoff() != 0 {
			t.Fatal("conflicting measurements", n)
		}
	}
}

func TestBeaconBaselineCoverage(t *testing.T) {
	const full, cutoff qos.Echoes = 1<<30 - 1, 1<<25 - 1
	ok := cityReplies{City: "Париж", Round: qos.Round{full, full}}
	mute := cityReplies{City: "Франкфурт", Round: qos.Round{0, 0}, Fast: qos.Round{0, 0}}
	stop := cityReplies{Round: qos.Round{cutoff, cutoff}}
	for _, tc := range []struct {
		cities []cityReplies
		want   string
		index  int
	}{
		{[]cityReplies{mute, mute, ok}, "unclear", -1}, // #103
		{[]cityReplies{ok, ok, mute}, "unclear", -1},   // #115
		{[]cityReplies{mute, mute, mute}, "no_reply", -1},
		{[]cityReplies{ok, ok, ok}, "no", 0},
		{[]cityReplies{ok, stop, mute}, "yes", 1},
		{[]cityReplies{mute, {}}, "unclear", -1},
		{[]cityReplies{{Round: mute.Round, Fast: ok.Round}}, "unclear", -1},
	} {
		got, i := beaconBaseline(tc.cities)
		if got != tc.want || i != tc.index {
			t.Fatalf("baseline %v gave %s/%d, want %s/%d", tc.cities, got, i, tc.want, tc.index)
		}
	}
	r := finish(&checkResult{Control: []cityReplies{mute, ok}, Freeze: "unclear"}, defaultSettings())
	if r.Recommend != nil || !strings.Contains(strings.Join(r.Summary, " "), mute.City) {
		t.Fatal("missing silent city or unexpected recommendation", r.Summary)
	}
}
