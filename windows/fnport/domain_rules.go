package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
)

// Compare the active profile, not the editor text, subscription metadata or
// formatting of the JSON restored from disk. Only DNS rules and theme are live.
func sameRunningConfig(old, next settings) bool {
	next.Theme = old.Theme
	next.Connection.RetryWindowsDNS = old.Connection.RetryWindowsDNS
	a, b := &old.Connection, &next.Connection
	b.Domains, b.SourceText, b.Subscription = a.Domains, a.SourceText, a.Subscription
	if slices.Equal(a.Processes, b.Processes) {
		b.Processes = a.Processes
	}
	if slices.Equal(old.Trace.Processes, next.Trace.Processes) {
		next.Trace.Processes = old.Trace.Processes
	}
	if a.Protocol == "warp" && b.Protocol == "warp" {
		b.Config, b.Final = a.Config, a.Final
	} else if !bytes.Equal(a.Config, b.Config) {
		// The editor can re-encode the same profile with another key order.
		// Preserve exact numbers and never log decoded credentials.
		decode := func(raw json.RawMessage) (any, error) {
			var v any
			d := json.NewDecoder(bytes.NewReader(raw))
			d.UseNumber()
			err := d.Decode(&v)
			return v, err
		}
		x, err := decode(a.Config)
		y, otherErr := decode(b.Config)
		if err != nil || otherErr != nil || !reflect.DeepEqual(x, y) {
			return false
		}
		b.Config = a.Config
	}
	return reflect.DeepEqual(old, next)
}

// An extra lease is keyed by its DNS question so removing one domain cannot
// remove a different domain (or Epic/Discord) using the same CDN address.
type domainRules struct {
	names           []string
	retryWindowsDNS bool
	leases          *vpn.LeaseCache
}

func (r *connectionRouter) domainNames() []string {
	if rules := r.extra.Load(); rules != nil {
		return rules.names
	}
	return r.settings.Domains
}

func (r *connectionRouter) serviceOf(ip netip.Addr) string {
	if svc := r.leases.ServiceOf(ip); svc != "" {
		return svc
	}
	if rules := r.extra.Load(); rules != nil && rules.leases.ServiceOf(ip) != "" {
		return "extra"
	}
	return ""
}

// DNS lookups run outside the lock. Check the current suffixes again on
// completion so a late answer cannot re-enable a deleted rule.
func (b *winDNSBroker) learnDomain(host string, reply []byte) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	b.domainMu.Lock()
	rules := b.router.extra.Load()
	var added []netip.Addr
	if vpn.MatchDomain(host, rules.names) {
		added = rules.leases.Learn(host, reply, time.Now())
	}
	b.domainMu.Unlock()
	b.installIPs(added)
}

func (b *winDNSBroker) replaceDomains(ctx context.Context, names []string, retryWindowsDNS bool) {
	b.domainMu.Lock()
	old := b.router.extra.Load()
	next := &domainRules{names: slices.Clone(names), leases: old.leases, retryWindowsDNS: retryWindowsDNS}
	if !slices.Equal(old.names, names) {
		next.leases.RetainServices(func(host string) bool { return vpn.MatchDomain(host, names) })
	}
	b.router.extra.Store(next)
	b.domainMu.Unlock()

	var added []string
	for _, name := range next.names {
		if !slices.Contains(old.names, name) {
			added = append(added, name)
		}
	}
	if len(added) > 0 {
		go b.refreshDomains(ctx, added)
	}
}

func (b *winDNSBroker) refreshDomains(ctx context.Context, names []string) {
	for _, host := range names {
		if ctx.Err() != nil {
			return
		}
		if !vpn.MatchDomain(host, b.router.domainNames()) {
			continue
		}
		ips := b.dohPrimary.LookupA(ctx, host)
		if len(ips) == 0 && ctx.Err() == nil {
			ips = b.dohFallback.LookupA(ctx, host)
		}
		if len(ips) == 0 {
			continue
		}
		b.domainMu.Lock()
		rules := b.router.extra.Load()
		var added []netip.Addr
		if ctx.Err() == nil && vpn.MatchDomain(host, rules.names) {
			added = rules.leases.AddStatic(host, ips, 15*time.Minute)
		}
		b.domainMu.Unlock()
		b.installIPs(added)
	}
}
