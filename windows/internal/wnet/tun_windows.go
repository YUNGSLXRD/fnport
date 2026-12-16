package wnet

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// the adapter's own address; Windows uses it as the source of what it routes into the adapter
var tunAddr = netip.MustParsePrefix("10.254.77.2/24")

// TunDNSAddr is the on-link IPv4 address on the Wintun subnet used by fnport's in-process DNS broker.
var TunDNSAddr = netip.MustParseAddr("10.254.77.1")

type wintunDev struct {
	nt    *tun.NativeTun
	luid  winipcfg.LUID
	bufs  [][]byte
	sizes []int
	wmu   sync.Mutex // the adapter takes one writer at a time
}

func (d *wintunDev) ReadPacket(buf []byte) (int, error) {
	d.bufs[0] = buf
	if _, err := d.nt.Read(d.bufs, d.sizes, 0); err != nil {
		return 0, err
	}
	return d.sizes[0], nil
}

func (d *wintunDev) WritePacket(pkt []byte) error {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	_, err := d.nt.Write([][]byte{pkt}, 0)
	return err
}

func (d *wintunDev) Close() error { return d.nt.Close() }

// AddRoute sends one more network into the adapter while it runs
func (d *wintunDev) AddRoute(p netip.Prefix) error {
	return d.luid.AddRoute(p, netip.IPv4Unspecified(), 0)
}

var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// FlushDNSCache asks Windows DNS Client to drop stale cached entries (for example ISP CDN
// addresses cached before fnport's DNS broker came up). Best-effort; errors are ignored.
func FlushDNSCache() {
	if procDnsFlushResolverCache.Find() == nil {
		_, _, _ = procDnsFlushResolverCache.Call()
	}
}

// OpenTun creates the adapter (removed again on Close, or when this process ends) and routes
// the given networks into it.
func OpenTun(name string, routes []netip.Prefix) (Dev, netip.Addr, error) {
	return OpenTunWithDNS(name, routes, nil)
}

// OpenTunWithDNS creates the adapter, optionally configures interface DNS servers on it,
// and installs the initial IPv4 routes.
func OpenTunWithDNS(name string, routes []netip.Prefix, dns []netip.Addr) (Dev, netip.Addr, error) {
	if p := WintunMissing(); p != "" {
		return nil, netip.Addr{}, errors.New(p)
	}
	tun.WintunTunnelType = "fnport" // adapter type fnport, not WireGuard
	dev, err := tun.CreateTUN(name, 1420)
	if err != nil {
		return nil, netip.Addr{}, wintunErr(err)
	}
	nt := dev.(*tun.NativeTun)
	luid := winipcfg.LUID(nt.LUID())
	fail := func(what string, err error) (Dev, netip.Addr, error) {
		nt.Close()
		return nil, netip.Addr{}, fmt.Errorf("%s: %w", what, err)
	}
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{tunAddr}); err != nil {
		return fail("адрес адаптера", err)
	}
	ipif, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return fail("настройки адаптера", err)
	}
	// no duplicate address detection: the address is usable at once
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.ManagedAddressConfigurationSupported = false
	ipif.OtherStatefulConfigurationSupported = false
	ipif.NLMTU = 1420
	if len(dns) > 0 {
		ipif.UseAutomaticMetric = false
		ipif.Metric = 5
	}
	if err := ipif.Set(); err != nil {
		return fail("настройки адаптера", err)
	}
	if len(dns) > 0 {
		if err := luid.SetDNS(windows.AF_INET, dns, nil); err != nil {
			return fail("DNS адаптера", err)
		}
		FlushDNSCache()
	}
	for _, r := range routes {
		if err := luid.AddRoute(r, netip.IPv4Unspecified(), 0); err != nil {
			return fail("маршрут "+r.String(), err)
		}
	}
	// the adapter needs a moment before Windows sends through it
	time.Sleep(1500 * time.Millisecond)
	return &wintunDev{nt: nt, luid: luid, bufs: make([][]byte, 1), sizes: make([]int, 1)}, tunAddr.Addr(), nil
}
