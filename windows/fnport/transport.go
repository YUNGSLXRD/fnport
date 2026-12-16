package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
)

const connectionCoreVersion = "1.14.4"

type connectionSettings struct {
	Enabled         bool                    `json:"enabled"`
	Protocol        string                  `json:"protocol"`
	Config          json.RawMessage         `json:"config,omitempty"`
	SourceText      string                  `json:"source_text,omitempty"`
	Processes       []string                `json:"processes,omitempty"`
	Domains         []string                `json:"domains,omitempty"`
	RetryWindowsDNS bool                    `json:"retry_windows_dns,omitempty"`
	Epic            bool                    `json:"epic"`
	EpicAlways      bool                    `json:"epic_always,omitempty"`
	EpicIslands     bool                    `json:"epic_islands,omitempty"`
	Discord         bool                    `json:"discord"`
	GameUDP         bool                    `json:"game_udp,omitempty"`
	Final           string                  `json:"final,omitempty"`
	Subscription    *connectionSubscription `json:"subscription,omitempty"`
}

// gameUDPEnabled reports whether Fortnite match/control UDP is explicitly routed
// through the user's own VPN or AmneziaWG tunnel (never free WARP).
func (s connectionSettings) gameUDPEnabled() bool {
	return s.Enabled && s.GameUDP && s.Protocol != "" && s.Protocol != "warp" && s.Protocol != "off"
}

type connectionProtocol struct {
	ID, Label string
}

// connectionProtocols lists the focused, UDP-capable protocol set supported by fnport.
func connectionProtocols() []connectionProtocol {
	return []connectionProtocol{
		{"warp", "WARP"},
		{"amneziawg", "AmneziaWG / WireGuard"},
		{"vless", "VLESS"},
		{"hysteria2", "Hysteria 2"},
		{"shadowsocks", "Shadowsocks"},
		{"trojan", "Trojan"},
		{"socks", "SOCKS5"},
	}
}

func (s connectionSettings) validate() error {
	for _, d := range s.Domains {
		if vpn.CleanDomain(d) == "" {
			return errors.New("проверьте список доменов подключения")
		}
	}
	if !s.Enabled || s.Protocol == "warp" || s.Protocol == "off" {
		return nil
	}
	if s.Protocol == "amneziawg" {
		return validateNativeAWG(s.Config)
	}
	_, _, err := connectionConfig(s, "physical", 1, "validation", "validation")
	return err
}

// No user-supplied JSON values or core diagnostics may appear in returned errors:
// a malformed type, tag or even parser diagnostic may contain credentials.
func connectionConfig(s connectionSettings, iface string, port int, user, password string) ([]byte, bool, error) {
	return compileConnection(s, iface, port, user, password, nil)
}

func compileConnection(s connectionSettings, iface string, port int, user, password string, bootstrap *vpn.NodeDNS) ([]byte, bool, error) {
	fail := func(msg string) ([]byte, bool, error) { return nil, false, errors.New(msg) }
	if strings.TrimSpace(iface) == "" {
		return fail("connection requires a physical interface")
	}
	if s.Protocol == "" {
		return fail("select a connection protocol")
	}
	if s.Protocol == "warp" || s.Protocol == "amneziawg" {
		return fail("selected protocol uses the native parent transport")
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(s.Config))
	dec.UseNumber()
	if dec.Decode(&root) != nil || root == nil {
		return fail("connection config must be a JSON object")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return fail("connection config must contain one JSON object")
	}
	// Reject remote whole-config routing/listeners; only fnport owns these.
	for _, key := range []string{"inbounds", "route", "experimental", "services", "network_namespaces"} {
		if _, ok := root[key]; ok {
			return fail("imported listeners, routing, services and experimental APIs are prohibited")
		}
	}
	if err := connectionSafeFields(root, iface); err != nil {
		return nil, false, err
	}
	_, outFull := root["outbounds"]
	_, epFull := root["endpoints"]
	full := outFull || epFull
	final := s.Final
	if !full {
		typ, _ := root["type"].(string)
		if typ == "" || (s.Protocol != "custom" && typ != s.Protocol) {
			return fail("тип профиля не совпадает с выбранным протоколом")
		}
		tag, _ := root["tag"].(string)
		if tag == "" {
			tag = "fnport-out"
			root["tag"] = tag
		}
		if final != "" && final != tag {
			return fail("тег выхода не совпадает с профилем")
		}
		final = tag
		root = map[string]any{"outbounds": []any{root}}
	} else if final == "" {
		return fail("для расширенного JSON нужен тег выхода")
	}
	nodes := map[string]map[string]any{}
	for _, key := range []string{"outbounds", "endpoints"} {
		raw, exists := root[key]
		if !exists {
			continue
		}
		list, ok := raw.([]any)
		if !ok {
			return fail("outbounds и endpoints должны быть массивами")
		}
		for _, v := range list {
			obj, ok := v.(map[string]any)
			if !ok {
				return fail("элемент outbounds должен быть объектом")
			}
			tag, _ := obj["tag"].(string)
			typ, _ := obj["type"].(string)
			if tag == "" || typ == "" || nodes[tag] != nil {
				return fail("у каждого выхода должны быть уникальные tag и type")
			}
			nodes[tag] = obj
		}
	}
	if nodes[final] == nil {
		return fail("указанный тег выхода не найден")
	}
	if s.Protocol != "custom" {
		typ, _ := nodes[final]["type"].(string)
		if typ != s.Protocol {
			return fail("тип выхода не совпадает с выбранным протоколом")
		}
	}
	for _, obj := range nodes {
		typ, _ := obj["type"].(string)
		switch typ {
		case "selector", "urltest", "block", "dns":
		default:
			obj["bind_interface"] = iface
		}
	}
	udp := connectionUDP(nodes, final, map[string]bool{})
	if s.Discord && !udp {
		return fail("выбранный профиль не поддерживает UDP, необходимый для голосовых каналов Discord")
	}
	root["log"] = map[string]any{"level": "error", "output": "stderr"}
	if root["dns"] == nil {
		// Validation is side-effect free. A profile with its own DNS keeps it.
		var server map[string]any
		if bootstrap != nil {
			var err error
			server, err = setupNodeDNS(bootstrap, nodes)
			if err != nil {
				return nil, false, err
			}
		}
		if server == nil {
			p := vpn.DNSProviders["cloudflare"]
			server = map[string]any{"type": "https", "tag": "bootstrap", "server": p.IP, "path": p.Path, "bind_interface": iface, "tls": map[string]any{"enabled": true, "server_name": p.Host}}
		}
		root["dns"] = map[string]any{"servers": []any{server}}
	}
	routeObj := map[string]any{
		"final":                   final,
		"default_interface":       iface,
		"auto_detect_interface":   false,
		"default_domain_resolver": map[string]any{"server": "bootstrap", "strategy": "ipv4_only"},
	}
	if dnsObj, ok := root["dns"].(map[string]any); ok {
		if servers, ok := dnsObj["servers"].([]any); ok && len(servers) > 0 {
			if first, ok := servers[0].(map[string]any); ok {
				if tag, _ := first["tag"].(string); tag != "" && tag != "bootstrap" {
					routeObj["default_domain_resolver"] = map[string]any{"server": tag, "strategy": "ipv4_only"}
				}
			}
		}
	}
	root["route"] = routeObj
	root["inbounds"] = []any{map[string]any{"type": "socks", "tag": "fnport-local", "listen": "127.0.0.1", "listen_port": port,
		"users": []any{map[string]any{"username": user, "password": password}}}}
	b, err := json.Marshal(root)
	if err != nil {
		return fail("cannot encode connection config")
	}
	return b, udp, nil
}

// Unknown outbound options are preserved. Known ways of opening imported
// listeners, creating system TUNs or bypassing interface binding are forbidden.
func connectionSafeFields(v any, iface string) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if strings.HasSuffix(k, "_path") || k == "command" || k == "executable" || k == "arguments" {
				return errors.New("в профиле запрещены локальные файлы и команды")
			}
			switch k {
			case "listen", "listen_port", "external_controller", "external_ui", "clash_api", "v2ray_api", "ssh_server", "relay_server_port":
				return errors.New("imported listener or API settings are prohibited")
			case "system_interface", "system":
				if val != false {
					return errors.New("system interfaces are prohibited; use userspace endpoints")
				}
			case "auto_route", "auto_redirect", "set_system_proxy", "netns", "routing_mark", "inet4_bind_address", "inet6_bind_address":
				return errors.New("imported system routing and binding overrides are prohibited")
			case "bind_interface":
				x[k] = iface
			}
			if err := connectionSafeFields(val, iface); err != nil {
				return err
			}
		}
	case []any:
		for _, val := range x {
			if err := connectionSafeFields(val, iface); err != nil {
				return err
			}
		}
	}
	return nil
}

// Conservative for selectors and unknown protocols: every selectable branch
// must support datagrams. Custom future protocols still work for TCP.
func connectionUDP(nodes map[string]map[string]any, tag string, visiting map[string]bool) bool {
	n := nodes[tag]
	if n == nil || visiting[tag] {
		return false
	}
	visiting[tag] = true
	defer delete(visiting, tag)
	typ, _ := n["type"].(string)
	if network, ok := n["network"].(string); ok && network != "" && network != "udp" {
		return false
	}
	if networks, ok := n["network"].([]any); ok && len(networks) > 0 {
		udp := false
		for _, network := range networks {
			if network == "udp" {
				udp = true
			}
		}
		if !udp {
			return false
		}
	}
	switch typ {
	case "selector", "urltest":
		branches, ok := n["outbounds"].([]any)
		if !ok || len(branches) == 0 {
			return false
		}
		for _, b := range branches {
			t, ok := b.(string)
			if !ok || !connectionUDP(nodes, t, visiting) {
				return false
			}
		}
		return true
	case "socks":
		if ver, _ := n["version"].(string); ver == "4" || ver == "4a" {
			return false
		}
	case "http", "ssh", "tor", "shadowtls", "naive", "block", "dns":
		return false
	default:
		if !vpn.CoreOutbounds[typ] && typ != "direct" && typ != "wireguard" {
			return false
		}
	}
	// Conservatively reject detours with unverified packet support.
	if detour, _ := n["detour"].(string); detour != "" && !connectionUDP(nodes, detour, visiting) {
		return false
	}
	return true
}

type connectionTransport struct {
	address, user, password string
	udpSupported            bool
	ctx                     context.Context
	cancel                  context.CancelFunc
	done                    chan struct{}
	mu                      sync.Mutex
	closed                  bool
	retiring                bool
	exitCode                int
	exitUnexpected          bool
	conns                   map[*connectionTracked]struct{}
	once                    sync.Once
}

type connectionCommand func(context.Context, ...string) *exec.Cmd

func startConnection(ctx context.Context, s connectionSettings, iface string) (*connectionTransport, error) {
	path := filepath.Join(appDir(), "sing-box.exe")
	return startConnectionCommand(ctx, s, iface, func(ctx context.Context, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Dir = appDir()
		return cmd
	})
}

// stdin is supported by the pinned official core's readConfigAt for both
// check and run: github.com/SagerNet/sing-box/blob/v1.14.4/cmd/sing-box/cmd_run.go.
// No config files, temporary directories or diagnostic logs are created.
func startConnectionCommand(ctx context.Context, s connectionSettings, iface string, command connectionCommand) (*connectionTransport, error) {
	return runConnectionCore(ctx, s, iface, command, &vpn.NodeDNS{})
}

func runConnectionCore(ctx context.Context, s connectionSettings, iface string, command connectionCommand, bootstrap *vpn.NodeDNS) (*connectionTransport, error) {
	if !s.Enabled {
		return nil, errors.New("connection is disabled")
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	if s.Protocol == "warp" || s.Protocol == "amneziawg" {
		return nil, errors.New("selected protocol uses the native parent transport")
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, errors.New("cannot generate local SOCKS credentials")
	}
	user, password := hex.EncodeToString(random[:16]), hex.EncodeToString(random[16:])
	// Core cannot inherit a pre-bound listener. Reserve then release an ephemeral
	// port; authenticated readiness prevents accepting an unrelated listener.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, errors.New("cannot reserve local SOCKS port")
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	defer bootstrap.CloseUnused()
	config, udp, err := compileConnection(s, iface, port, user, password, bootstrap)
	if err != nil {
		return nil, err
	}
	checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	versionCmd := command(checkCtx, "version")
	connectionPrepareCommand(versionCmd)
	var version connectionVersionWriter
	versionCmd.Stdout = &version
	versionCmd.Stderr = io.Discard
	err = versionCmd.Run()
	if err != nil || !strings.HasPrefix(version.text, "sing-box version "+connectionCoreVersion+"\n") {
		cancel()
		return nil, errors.New("bundled sing-box.exe must be official version " + connectionCoreVersion)
	}
	check := command(checkCtx, "check", "-c", "stdin")
	connectionPrepareCommand(check)
	check.Stdin = bytes.NewReader(config)
	check.Stdout = io.Discard
	check.Stderr = io.Discard
	err = check.Run()
	cancel()
	if err != nil {
		return nil, errors.New("bundled sing-box rejected connection config or lacks required features (diagnostics withheld to protect credentials)")
	}
	life, stop := context.WithCancel(ctx)
	cmd := command(life, "run", "-c", "stdin")
	connectionPrepareCommand(cmd)
	cmd.Stdin = bytes.NewReader(config)
	cmd.Stdout = io.Discard
	var diagnostic connectionCoreDiagnostic
	cmd.Stderr = io.MultiWriter(&diagnostic, &coreStageWriter{})
	started := time.Now()
	if cmd.Start() != nil {
		stop()
		return nil, errors.New("cannot start bundled sing-box.exe")
	}
	bootstrap.Start(life)
	c := &connectionTransport{address: net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), user: user, password: password, udpSupported: udp,
		ctx: life, cancel: stop, done: make(chan struct{}), conns: map[*connectionTracked]struct{}{}}
	go func() {
		_ = cmd.Wait()
		c.mu.Lock()
		c.exitCode = cmd.ProcessState.ExitCode()
		c.exitUnexpected = !c.closed && life.Err() == nil
		unexpected, code := c.exitUnexpected, c.exitCode
		c.mu.Unlock()
		if unexpected {
			logf("Подключения: sing-box неожиданно завершился; код %d (0x%08X), работал %s, диагностика %s. Дополнительное подключение недоступно.", code, uint32(code), time.Since(started).Round(time.Millisecond), diagnostic.category())
		}
		stop()
		bootstrap.Wait()
		close(c.done)
		c.close()
	}()
	go func() { <-life.Done(); c.close() }()
	ready, finish := context.WithTimeout(life, 8*time.Second)
	defer finish()
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for {
		attempt, end := context.WithTimeout(ready, 200*time.Millisecond)
		conn, e := c.authenticate(attempt)
		end()
		if e == nil {
			conn.Close()
			return c, nil
		}
		select {
		case <-c.done:
			c.close()
			return nil, errors.New("sing-box exited before local SOCKS became ready")
		case <-ready.Done():
			c.close()
			return nil, errors.New("local authenticated SOCKS did not become ready")
		case <-tick.C:
		}
	}
}

// Bound stdout collection: version output is not logged or included in errors.
type connectionVersionWriter struct{ text string }

func (w *connectionVersionWriter) Write(b []byte) (int, error) {
	n := len(b)
	if len(w.text) < 256 {
		limit := 256 - len(w.text)
		if len(b) > limit {
			b = b[:limit]
		}
		w.text += string(b)
	}
	w.text = strings.ReplaceAll(w.text, "\r\n", "\n")
	return n, nil
}

func (c *connectionTransport) close() {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		list := make([]*connectionTracked, 0, len(c.conns))
		for v := range c.conns {
			list = append(list, v)
		}
		c.mu.Unlock()
		if c.cancel != nil {
			c.cancel()
		}
		for _, v := range list {
			v.Close()
		}
	})
	if c.done != nil {
		<-c.done
	}
}

type connectionTracked struct {
	net.Conn
	owner *connectionTransport
	once  sync.Once
}

func (c *connectionTracked) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		owner := c.owner
		owner.mu.Lock()
		delete(owner.conns, c)
		last := owner.retiring && len(owner.conns) == 0
		owner.mu.Unlock()
		if last && owner.cancel != nil {
			owner.cancel()
		}
	})
	return err
}

// Keep established flows alive on the old core until their owners close them.
func (c *connectionTransport) retire() {
	c.mu.Lock()
	c.retiring = true
	idle := len(c.conns) == 0
	c.mu.Unlock()
	if idle && c.cancel != nil {
		c.cancel()
	}
}

func (c *connectionTransport) track(conn net.Conn) (net.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.retiring {
		conn.Close()
		return nil, net.ErrClosed
	}
	t := &connectionTracked{Conn: conn, owner: c}
	if c.conns == nil {
		c.conns = map[*connectionTracked]struct{}{}
	}
	c.conns[t] = struct{}{}
	return t, nil
}

// Cancellation applies to setup; after return the caller owns deadlines and
// Close, while parent-context cancellation/transport close closes every flow.
func (c *connectionTransport) setup(ctx context.Context) (context.Context, func()) {
	setup, cancel := context.WithTimeout(ctx, 10*time.Second)
	stop := context.AfterFunc(c.ctx, cancel)
	return setup, func() { stop(); cancel() }
}
func connectionIOContext(ctx context.Context, conn net.Conn) func() {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()); close(done) })
	return func() {
		if !stop() {
			<-done
		}
		_ = conn.SetDeadline(time.Time{})
	}
}

// RFC 1928 / 1929, requiring username/password even if the listener offers
// unauthenticated access. Used for both TCP and UDP control connections.
func (c *connectionTransport) authenticate(ctx context.Context) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.address)
	if err != nil {
		return nil, connectionFailure("local_connect", err)
	}
	reset := connectionIOContext(ctx, conn)
	defer reset()
	fail := func(err error) (net.Conn, error) { conn.Close(); return nil, connectionFailure("local_auth", err) }
	if err := connectionWrite(conn, []byte{5, 1, 2}); err != nil {
		return fail(err)
	}
	var reply [2]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil || reply != [2]byte{5, 2} {
		return fail(err)
	}
	auth := []byte{1, byte(len(c.user))}
	auth = append(auth, c.user...)
	auth = append(auth, byte(len(c.password)))
	auth = append(auth, c.password...)
	if err = connectionWrite(conn, auth); err != nil {
		return fail(err)
	}
	if _, err = io.ReadFull(conn, reply[:]); err != nil || reply != [2]byte{1, 0} {
		return fail(err)
	}
	return conn, nil
}
func connectionWrite(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func connectionAddress(dst netip.AddrPort) []byte {
	addr := dst.Addr().Unmap()
	var b []byte
	if addr.Is4() {
		a := addr.As4()
		b = append([]byte{1}, a[:]...)
	} else {
		a := addr.As16()
		b = append([]byte{4}, a[:]...)
	}
	return binary.BigEndian.AppendUint16(b, dst.Port())
}
func connectionReadAddress(r io.Reader) (netip.AddrPort, error) {
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return netip.AddrPort{}, err
	}
	size := 0
	switch t[0] {
	case 1:
		size = 4
	case 4:
		size = 16
	default:
		return netip.AddrPort{}, errors.New("SOCKS reply must use an IP address")
	}
	b := make([]byte, size+2)
	if _, err := io.ReadFull(r, b); err != nil {
		return netip.AddrPort{}, err
	}
	a, _ := netip.AddrFromSlice(b[:size])
	return netip.AddrPortFrom(a.Unmap(), binary.BigEndian.Uint16(b[size:])), nil
}
func connectionRequest(ctx context.Context, conn net.Conn, cmd byte, dst netip.AddrPort) (netip.AddrPort, error) {
	reset := connectionIOContext(ctx, conn)
	defer reset()
	req := append([]byte{5, cmd, 0}, connectionAddress(dst)...)
	if err := connectionWrite(conn, req); err != nil {
		return netip.AddrPort{}, connectionFailure("socks_write", err)
	}
	var head [3]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return netip.AddrPort{}, connectionFailure("socks_read", err)
	}
	if head != [3]byte{5, 0, 0} {
		return netip.AddrPort{}, &connectionSetupError{stage: "socks_reply", code: uint32(head[1])}
	}
	addr, err := connectionReadAddress(conn)
	if err != nil {
		return netip.AddrPort{}, errors.New("invalid SOCKS reply address")
	}
	return addr, nil
}
func (c *connectionTransport) dial(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	if !dst.IsValid() || dst.Port() == 0 {
		return nil, errors.New("invalid TCP destination")
	}
	ctx, finish := c.setup(ctx)
	defer finish()
	conn, err := c.authenticate(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = connectionRequest(ctx, conn, 1, dst); err != nil {
		conn.Close()
		return nil, err
	}
	return c.track(conn)
}
func (c *connectionTransport) udp(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	if !c.udpSupported {
		return nil, errors.New("UDP is unsupported or unverified for the selected connection protocol")
	}
	if !dst.IsValid() || dst.Port() == 0 {
		return nil, errors.New("invalid UDP destination")
	}
	ctx, finish := c.setup(ctx)
	defer finish()
	control, err := c.authenticate(ctx)
	if err != nil {
		return nil, err
	}
	// Bind before ASSOCIATE so the client port is supplied as required by RFC1928.
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		control.Close()
		return nil, errors.New("cannot open local UDP socket")
	}
	relay, err := connectionRequest(ctx, control, 3, socket.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		socket.Close()
		control.Close()
		return nil, err
	}
	if relay.Addr().IsUnspecified() {
		relay = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), relay.Port())
	}
	if !relay.Addr().IsLoopback() || !relay.Addr().Is4() || relay.Port() == 0 {
		socket.Close()
		control.Close()
		return nil, errors.New("SOCKS UDP relay must be IPv4 loopback")
	}
	u := &connectionDatagrams{socket: socket, control: control, relay: relay, target: netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())}
	tracked, err := c.track(u)
	if err != nil {
		return nil, err
	}
	// RFC1928: association ends when the TCP control connection closes.
	go func() { _, _ = io.Copy(io.Discard, control); tracked.Close() }()
	return tracked, nil
}

type connectionDatagrams struct {
	socket        *net.UDPConn
	control       net.Conn
	relay, target netip.AddrPort
	once          sync.Once
}

func (u *connectionDatagrams) Read(b []byte) (int, error) {
	packet := make([]byte, 65535)
	for {
		n, from, err := u.socket.ReadFromUDPAddrPort(packet)
		if err != nil {
			return 0, err
		}
		if from != u.relay {
			continue
		}
		if n < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
			return 0, errors.New("invalid or fragmented SOCKS UDP datagram")
		}
		r := bytes.NewReader(packet[3:n])
		dst, err := connectionReadAddress(r)
		if err != nil || dst != u.target {
			return 0, errors.New("SOCKS UDP reply target mismatch")
		}
		payload := packet[n-r.Len() : n]
		copied := copy(b, payload)
		if copied < len(payload) {
			return copied, io.ErrShortBuffer
		}
		return copied, nil
	}
}
func (u *connectionDatagrams) Write(b []byte) (int, error) {
	header := append([]byte{0, 0, 0}, connectionAddress(u.target)...)
	if len(b)+len(header) > 65507 {
		return 0, errors.New("SOCKS UDP datagram too large")
	}
	packet := append(header, b...)
	n, err := u.socket.WriteToUDPAddrPort(packet, u.relay)
	if err != nil {
		return 0, err
	}
	if n != len(packet) {
		return 0, io.ErrShortWrite
	}
	return len(b), nil
}
func (u *connectionDatagrams) Close() error {
	var err error
	u.once.Do(func() { err = u.socket.Close(); u.control.Close() })
	return err
}
func (u *connectionDatagrams) LocalAddr() net.Addr               { return u.socket.LocalAddr() }
func (u *connectionDatagrams) RemoteAddr() net.Addr              { return net.UDPAddrFromAddrPort(u.target) }
func (u *connectionDatagrams) SetDeadline(t time.Time) error     { return u.socket.SetDeadline(t) }
func (u *connectionDatagrams) SetReadDeadline(t time.Time) error { return u.socket.SetReadDeadline(t) }
func (u *connectionDatagrams) SetWriteDeadline(t time.Time) error {
	return u.socket.SetWriteDeadline(t)
}

func connectionPrepareCommand(cmd *exec.Cmd) {
	cmd.WaitDelay = 2 * time.Second
	connectionHideWindow(cmd)
}
