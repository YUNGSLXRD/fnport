package main

import "testing"

func TestWintunProblemStopsEveryStart(t *testing.T) {
	problem := "wintun.dll заблокирован"
	previous := wintunCheck
	wintunCheck = func() string { return problem }
	t.Cleanup(func() { wintunCheck = previous })

	c := newController(settings{})
	c.persist = func(settings) error {
		t.Error("attempt to apply a recommendation before checking Wintun")
		return nil
	}

	if err := c.startFromCheck(&settings{}); err == nil || err.Error() != problem {
		t.Fatalf("provider check start: %v", err)
	}

	c.toggle()
	if st, err := c.state(); st != stateOff || err != problem {
		t.Fatalf("toggle start: state %v, error %q", st, err)
	}
}
