package hysteria2

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/randv2"
	qtls "github.com/metacubex/sing-quic"
	hyCC "github.com/metacubex/sing-quic/hysteria2/congestion"
	"github.com/metacubex/sing-quic/hysteria2/internal/protocol"
	"github.com/metacubex/sing-quic/hysteria2/realm"
	"github.com/metacubex/sing/common"
	"github.com/metacubex/sing/common/baderror"
	E "github.com/metacubex/sing/common/exceptions"
	"github.com/metacubex/sing/common/logger"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/tls"
)

type ClientOptions struct {
	Context        context.Context
	QuicDialer     qtls.QuicDialer
	PacketListener qtls.PacketDialer
	Logger         logger.Logger
	BrutalDebug    bool
	ServerAddress  M.Socksaddr
	ServerPorts    []uint16
	HopInterval    time.Duration
	HopIntervalMax time.Duration
	// HopNoReplyTimeout: with port hopping, hop immediately when packets have
	// been sent but nothing has been received for this long (0 = disabled).
	HopNoReplyTimeout time.Duration
	// HopNoReplyPackets: minimum packets sent during the silent period before
	// hopping (0 = default 3). Keep it low: on a dead path QUIC backs off and
	// only sends a few probes.
	HopNoReplyPackets uint64
	// HopPreferPort: a "home" port (e.g. 443, need not be in ServerPorts).
	// Connections start there and stay there without interval hopping; when
	// it stops answering they move to ServerPorts and retry home after
	// HopPreferRetry, doubling up to HopPreferRetryMax while it keeps failing.
	HopPreferPort      uint16
	HopPreferRetry     time.Duration
	HopPreferRetryMax  time.Duration
	SendBPS            uint64
	ReceiveBPS         uint64
	SalamanderPassword string
	GeckoPassword      string
	GeckoMinPacketSize int
	GeckoMaxPacketSize int
	Password           string
	TLSConfig          *tls.Config
	QUICConfig         *quic.Config
	UDPDisabled        bool
	RealmOptions       *realm.Options
	SetBBRCongestion   SetCongestionControllerFunc
	UdpMTU             int
	HandshakeTimeout   time.Duration
	EnableZeroRTT      bool
}

type Client struct {
	ctx                context.Context
	quicDialer         qtls.QuicDialer
	packetDialer       qtls.PacketDialer
	logger             logger.Logger
	brutalDebug        bool
	serverAddress      M.Socksaddr
	serverPorts        []uint16
	hopInterval        time.Duration
	hopIntervalMax     time.Duration
	hopNoReplyTimeout  time.Duration
	hopNoReplyPackets  uint64
	hopPreferPort      uint16
	hopPreferRetry     time.Duration
	hopPreferRetryMax  time.Duration
	sendBPS            uint64
	receiveBPS         uint64
	salamanderPassword string
	geckoPassword      string
	geckoMinPacketSize int
	geckoMaxPacketSize int
	password           string
	tlsConfig          *tls.Config
	quicConfig         *quic.Config
	udpDisabled        bool
	realmOptions       *realm.Options
	controlClient      *realm.ControlClient
	setBBRCongestion   SetCongestionControllerFunc
	udpMTU             int
	handshakeTimeout   time.Duration
	enableZeroRTT      bool

	connAccess sync.Mutex
	conn       *clientQUICConnection
	pending    *clientOffer

	// preferred-port state, shared by all connections of this client
	preferAccess  sync.Mutex
	preferRetryAt time.Time     // don't use the preferred port before this
	preferBackoff time.Duration // current retry delay; 0 = it works
}

func NewClient(options ClientOptions) (*Client, error) {
	quicConfig := &quic.Config{}
	if options.QUICConfig != nil {
		quicConfig = options.QUICConfig
	}
	quicConfig.DisablePathMTUDiscovery = !(runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "android" || runtime.GOOS == "darwin")
	quicConfig.EnableDatagrams = !options.UDPDisabled
	if quicConfig.InitialStreamReceiveWindow == 0 {
		quicConfig.InitialStreamReceiveWindow = DefaultStreamReceiveWindow
	}
	if quicConfig.MaxStreamReceiveWindow == 0 {
		quicConfig.MaxStreamReceiveWindow = DefaultStreamReceiveWindow
	}
	if quicConfig.InitialConnectionReceiveWindow == 0 {
		quicConfig.InitialConnectionReceiveWindow = DefaultConnReceiveWindow
	}
	if quicConfig.MaxConnectionReceiveWindow == 0 {
		quicConfig.MaxConnectionReceiveWindow = DefaultConnReceiveWindow
	}
	if quicConfig.MaxIdleTimeout == 0 {
		quicConfig.MaxIdleTimeout = DefaultMaxIdleTimeout
	}
	if quicConfig.KeepAlivePeriod == 0 {
		quicConfig.KeepAlivePeriod = DefaultKeepAlivePeriod
	}
	if len(options.TLSConfig.NextProtos) == 0 {
		options.TLSConfig.NextProtos = []string{http3.NextProtoH3}
	}
	if options.RealmOptions != nil {
		if len(options.ServerPorts) > 0 {
			return nil, E.New("realm and port hopping are mutually exclusive")
		}
		if options.RealmOptions.IPVersion != 0 && options.RealmOptions.IPVersion != 4 && options.RealmOptions.IPVersion != 6 {
			return nil, E.New("invalid IP version: ", options.RealmOptions.IPVersion)
		}
	}
	if options.GeckoPassword != "" {
		if options.GeckoMinPacketSize == 0 {
			options.GeckoMinPacketSize = geckoDefaultMinPacketSize
		}
		if options.GeckoMaxPacketSize == 0 {
			options.GeckoMaxPacketSize = geckoDefaultMaxPacketSize
		}
		if options.GeckoMinPacketSize <= 0 || options.GeckoMinPacketSize > options.GeckoMaxPacketSize || options.GeckoMaxPacketSize > geckoMaxOnWireSize {
			return nil, E.New("gecko: invalid packet size range")
		}
	}
	if options.HopPreferPort != 0 {
		if len(options.ServerPorts) == 0 {
			return nil, E.New("hop prefer port requires server ports")
		}
		if options.HopPreferRetry <= 0 {
			options.HopPreferRetry = DefaultHopPreferRetry
		}
		if options.HopPreferRetryMax < options.HopPreferRetry {
			options.HopPreferRetryMax = DefaultHopPreferRetryMax
			if options.HopPreferRetryMax < options.HopPreferRetry {
				options.HopPreferRetryMax = options.HopPreferRetry
			}
		}
	}
	var controlClient *realm.ControlClient
	if options.RealmOptions != nil {
		var err error
		controlClient, err = realm.NewControlClient(options.RealmOptions.ServerURL, options.RealmOptions.Token, options.RealmOptions.HTTPClient)
		if err != nil {
			return nil, E.Cause(err, "create control client")
		}
	}
	client := &Client{
		ctx:                options.Context,
		quicDialer:         options.QuicDialer,
		packetDialer:       options.PacketListener,
		logger:             options.Logger,
		brutalDebug:        options.BrutalDebug,
		serverAddress:      options.ServerAddress,
		serverPorts:        options.ServerPorts,
		hopInterval:        options.HopInterval,
		hopIntervalMax:     options.HopIntervalMax,
		hopNoReplyTimeout:  options.HopNoReplyTimeout,
		hopNoReplyPackets:  options.HopNoReplyPackets,
		hopPreferPort:      options.HopPreferPort,
		hopPreferRetry:     options.HopPreferRetry,
		hopPreferRetryMax:  options.HopPreferRetryMax,
		sendBPS:            options.SendBPS,
		receiveBPS:         options.ReceiveBPS,
		salamanderPassword: options.SalamanderPassword,
		geckoPassword:      options.GeckoPassword,
		geckoMinPacketSize: options.GeckoMinPacketSize,
		geckoMaxPacketSize: options.GeckoMaxPacketSize,
		password:           options.Password,
		tlsConfig:          options.TLSConfig,
		quicConfig:         quicConfig,
		udpDisabled:        options.UDPDisabled,
		realmOptions:       options.RealmOptions,
		controlClient:      controlClient,
		setBBRCongestion:   options.SetBBRCongestion,
		udpMTU:             options.UdpMTU,
		handshakeTimeout:   options.HandshakeTimeout,
		enableZeroRTT:      options.EnableZeroRTT,
	}
	return client, nil
}

func (c *Client) nextHopInterval() time.Duration {
	if c.hopInterval >= c.hopIntervalMax {
		return c.hopInterval
	}
	return c.hopInterval + time.Duration(randv2.Int64N(int64(c.hopIntervalMax-c.hopInterval)+1))
}

const (
	hopCheckInterval = 500 * time.Millisecond
	// A single trailing ACK-only packet is never answered by the peer, so only
	// treat silence as a dead path once QUIC has kept sending (retransmissions,
	// PTO probes, keep-alives) without getting anything back.
	hopNoReplyDefaultPackets = 3

	DefaultHopPreferRetry    = 5 * time.Minute
	DefaultHopPreferRetryMax = time.Hour

	defaultPreferHandshakeTimeout = 3 * time.Second
)

// preferUsable reports whether the preferred port may be used now.
func (c *Client) preferUsable() bool {
	if c.hopPreferPort == 0 {
		return false
	}
	c.preferAccess.Lock()
	defer c.preferAccess.Unlock()
	return !time.Now().Before(c.preferRetryAt)
}

// preferFailed backs off from the preferred port: first retry after
// hopPreferRetry, doubling up to hopPreferRetryMax.
func (c *Client) preferFailed(reason string) {
	c.preferAccess.Lock()
	if c.preferBackoff == 0 {
		c.preferBackoff = c.hopPreferRetry
	} else {
		c.preferBackoff *= 2
		if c.preferBackoff > c.hopPreferRetryMax {
			c.preferBackoff = c.hopPreferRetryMax
		}
	}
	backoff := c.preferBackoff
	c.preferRetryAt = time.Now().Add(backoff)
	c.preferAccess.Unlock()
	c.logger.Info("preferred port ", c.hopPreferPort, " failed (", reason, "), retry in ", backoff)
}

// preferHealthy resets the backoff once the preferred port has worked for a while.
func (c *Client) preferHealthy() {
	c.preferAccess.Lock()
	defer c.preferAccess.Unlock()
	if c.preferBackoff != 0 {
		c.preferBackoff = 0
		c.logger.Debug("preferred port ", c.hopPreferPort, " is healthy again")
	}
}

func (c *Client) randomServerPort(exclude int) int {
	port := int(c.serverPorts[randv2.IntN(len(c.serverPorts))])
	for len(c.serverPorts) > 1 && port == exclude {
		port = int(c.serverPorts[randv2.IntN(len(c.serverPorts))])
	}
	return port
}

func (c *Client) hopLoop(conn *clientQUICConnection) {
	c.logger.Debug("Entering hop loop ...")
	remoteAddr, ok := conn.quicConn.RemoteAddr().(*net.UDPAddr)
	if !ok || remoteAddr == nil {
		c.logger.Error("Failed to get remote address for hop", remoteAddr)
		return
	}
	prefer := int(c.hopPreferPort)
	currentPort := remoteAddr.Port
	onPrefer := func() bool { return prefer != 0 && currentPort == prefer }
	preferSince := time.Now() // when we (last) arrived on the preferred port

	var timer *time.Timer
	var timerC <-chan time.Time
	if c.hopInterval > 0 {
		timer = time.NewTimer(c.nextHopInterval())
		defer timer.Stop()
		timerC = timer.C
	}

	hopTo := func(port int, reason string) {
		currentPort = port
		targetAddr := *remoteAddr // make a copy
		targetAddr.Port = port    // only change port
		conn.quicConn.SetRemoteAddr(&targetAddr)
		if onPrefer() {
			preferSince = time.Now()
		}
		c.logger.Debug("Hopped to ", &targetAddr, " (", reason, ")")
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(c.nextHopInterval())
		}
	}

	// Periodic check: the no-reply watchdog (poll QUIC packet counters; when
	// packets keep going out but nothing has come back for hopNoReplyTimeout
	// the port is probably being dropped, so hop right away) and the return
	// to the preferred port.
	var checkC <-chan time.Time
	if c.hopNoReplyTimeout > 0 || prefer != 0 {
		ticker := time.NewTicker(hopCheckInterval)
		defer ticker.Stop()
		checkC = ticker.C
	}
	minPackets := c.hopNoReplyPackets
	if minPackets == 0 {
		minPackets = hopNoReplyDefaultPackets
	}
	stats := conn.quicConn.ConnectionStats()
	lastSent, lastRecv := stats.PacketsSent, stats.PacketsReceived
	var (
		waitingSince time.Time // first send after the last receive
		waitSentBase uint64    // PacketsSent just before waitingSince
		lastSendAt   time.Time
	)

	for {
		select {
		case <-timerC:
			if onPrefer() {
				// stay on the preferred port while it works
				timer.Reset(c.nextHopInterval())
				continue
			}
			hopTo(c.randomServerPort(currentPort), "interval")
			waitingSince = time.Time{}
			continue
		case now := <-checkC:
			stats = conn.quicConn.ConnectionStats()
			sent, recv := stats.PacketsSent, stats.PacketsReceived
			switch {
			case recv != lastRecv:
				waitingSince = time.Time{}
			case sent != lastSent:
				if waitingSince.IsZero() {
					waitingSince, waitSentBase = now, lastSent
				}
			case !waitingSince.IsZero() && now.Sub(lastSendAt) >= c.hopNoReplyTimeout:
				// we went quiet ourselves (e.g. a trailing ACK): nothing is owed
				waitingSince = time.Time{}
			}
			if sent != lastSent {
				lastSendAt = now
			}
			lastSent, lastRecv = sent, recv

			if c.hopNoReplyTimeout > 0 && !waitingSince.IsZero() &&
				now.Sub(waitingSince) >= c.hopNoReplyTimeout && sent-waitSentBase >= minPackets {
				reason := "no reply for " + now.Sub(waitingSince).Truncate(time.Millisecond).String()
				if onPrefer() {
					c.preferFailed(reason)
				}
				hopTo(c.randomServerPort(currentPort), reason)
				waitingSince = time.Time{}
				continue
			}
			if prefer == 0 {
				continue
			}
			if onPrefer() {
				if now.Sub(preferSince) >= c.hopPreferRetry {
					c.preferHealthy()
				}
			} else if c.preferUsable() {
				hopTo(prefer, "back to preferred port")
				waitingSince = time.Time{}
			}
			continue
		case <-c.ctx.Done():
		case <-conn.quicConn.Context().Done():
		case <-conn.connDone:
		}
		c.logger.Debug("Exiting hop loop ...")
		return
	}
}

func (c *Client) offer(ctx context.Context) (*clientQUICConnection, error) {
	c.connAccess.Lock()
	conn := c.conn
	if conn != nil && conn.active() {
		c.connAccess.Unlock()
		return conn, nil
	}

	// short-circuit if we don't need an independent handshake timeout
	// just follow the incoming context
	if c.handshakeTimeout <= 0 {
		defer c.connAccess.Unlock()
		conn, err := c.offerNew(ctx)
		if err != nil {
			return nil, err
		}
		c.conn = conn
		return conn, nil
	}

	pending := c.pending
	if pending != nil {
		c.connAccess.Unlock()
		select {
		case <-pending.done:
			return pending.conn, pending.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	// A pending offer is shared by concurrent callers. Do not derive offerCtx
	// from the foreground request ctx: a timed-out request must stop waiting for
	// the shared result, but it must not tear down the background QUIC dial that
	// may still be reused by later requests. The connection attempt is owned by
	// the client lifetime context instead.
	offerCtx := c.ctx
	if offerCtx == nil {
		offerCtx = context.Background()
	}
	offerCtx, cancel := common.ContextWithCancelCause(offerCtx)
	pending = &clientOffer{
		done:   make(chan struct{}),
		cancel: cancel,
	}
	c.pending = pending
	c.connAccess.Unlock()

	go c.completeOffer(pending, offerCtx)

	select {
	case <-pending.done:
		return pending.conn, pending.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) completeOffer(pending *clientOffer, offerCtx context.Context) {
	offerCtx, cancel := context.WithTimeout(offerCtx, c.handshakeTimeout) // c.handshakeTimeout must gather zero at here
	defer cancel()
	conn, err := c.offerNew(offerCtx)
	pending.cancel(nil)

	discardErr := err
	shouldDiscard := false
	c.connAccess.Lock()
	if pending.discarded {
		shouldDiscard = true
		if pending.cause != nil {
			discardErr = pending.cause
		}
		pending.err = discardErr
	} else {
		pending.conn = conn
		pending.err = err
		if err == nil {
			c.conn = conn
		}
	}
	if c.pending == pending {
		c.pending = nil
	}
	close(pending.done)
	c.connAccess.Unlock()

	if shouldDiscard && conn != nil {
		conn.closeWithError(discardErr)
	}
}

func (c *Client) offerNew(ctx context.Context) (*clientQUICConnection, error) {
	if c.realmOptions != nil {
		return c.offerNewRealm(ctx)
	}
	serverAddr := c.serverAddress
	if len(c.serverPorts) > 0 { // randomize select a port from serverPorts
		if c.preferUsable() {
			// Give the preferred port a bounded handshake so a blocked port
			// still leaves time to fall back to the hopping ports.
			timeout := c.hopNoReplyTimeout
			if timeout <= 0 {
				timeout = defaultPreferHandshakeTimeout
			}
			preferCtx, cancel := context.WithTimeout(ctx, timeout)
			serverAddr.Port = c.hopPreferPort
			conn, err := c.authenticateAndWrap(preferCtx, c.packetDialer, serverAddr)
			cancel()
			if err == nil {
				return conn, nil
			}
			c.preferFailed("handshake: " + err.Error())
			if ctx.Err() != nil {
				return nil, err
			}
		}
		serverAddr.Port = c.serverPorts[randv2.IntN(len(c.serverPorts))]
	}
	return c.authenticateAndWrap(ctx, c.packetDialer, serverAddr)
}

type realmFamilyConn struct {
	family         string
	ipv4           bool
	conn           net.PacketConn
	localAddresses []netip.AddrPort
}

func (c *Client) offerNewRealm(ctx context.Context) (*clientQUICConnection, error) {
	families, err := c.realmOpenFamilies(ctx)
	if err != nil {
		return nil, err
	}
	surviving, localAddresses, err := c.realmDiscoverFamilies(ctx, families)
	if err != nil {
		return nil, err
	}
	closeSurviving := func() {
		for _, family := range surviving {
			_ = family.conn.Close()
		}
	}
	localMetadata, err := realm.GeneratePunchMetadata()
	if err != nil {
		closeSurviving()
		return nil, E.Cause(err, "generate punch metadata")
	}
	response, err := c.controlClient.Connect(ctx, c.realmOptions.RealmID, localAddresses, localMetadata)
	if err != nil {
		closeSurviving()
		return nil, E.Cause(err, "realm connect")
	}
	winner, result, err := c.realmRacePunch(ctx, surviving, response.Addresses, response.PunchMetadata)
	if err != nil {
		return nil, err
	}
	packetConn := winner.conn
	peerAddr := M.SocksaddrFromNetIP(result.PeerAddr)
	packetDialer := qtls.PacketDialerFunc(func(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
		return packetConn, nil
	})
	return c.authenticateAndWrap(ctx, packetDialer, peerAddr)
}

func (c *Client) realmOpenFamilies(ctx context.Context) ([]*realmFamilyConn, error) {
	specs := []struct {
		family string
		ipv4   bool
		addr   M.Socksaddr
	}{
		{"v4", true, M.SocksaddrFrom(netip.IPv4Unspecified(), 0)},
		{"v6", false, M.SocksaddrFrom(netip.IPv6Unspecified(), 0)},
	}
	switch c.realmOptions.IPVersion {
	case 4:
		specs = specs[:1]
	case 6:
		specs = specs[1:]
	}
	conns := make([]*realmFamilyConn, len(specs))
	listenErrs := make([]error, len(specs))
	var wg sync.WaitGroup
	for i, spec := range specs {
		i, spec := i, spec
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, listenErr := c.packetDialer.ListenPacket(ctx, "udp", "", spec.addr.AddrPort())
			if listenErr != nil {
				listenErrs[i] = E.Cause(listenErr, spec.family)
				return
			}
			conns[i] = &realmFamilyConn{family: spec.family, ipv4: spec.ipv4, conn: conn}
		}()
	}
	wg.Wait()
	var families []*realmFamilyConn
	var errs []error
	for i, family := range conns {
		if family != nil {
			families = append(families, family)
			continue
		}
		errs = append(errs, listenErrs[i])
	}
	if len(families) == 0 {
		return nil, E.Cause(E.Errors(errs...), "listen UDP for realm")
	}
	return families, nil
}

func (c *Client) realmDiscoverFamilies(ctx context.Context, families []*realmFamilyConn) ([]*realmFamilyConn, []netip.AddrPort, error) {
	var needIPv4, needIPv6 bool
	for _, family := range families {
		if family.ipv4 {
			needIPv4 = true
		} else {
			needIPv6 = true
		}
	}
	stunServers, err := realm.ResolveSTUNServers(ctx, c.realmOptions.STUNServers, c.realmOptions.Resolver, needIPv4, needIPv6)
	if err != nil {
		for _, family := range families {
			_ = family.conn.Close()
		}
		return nil, nil, E.Cause(err, "resolve STUN servers")
	}
	type discoverResult struct {
		addrs []netip.AddrPort
		err   error
	}
	results := make([]discoverResult, len(families))
	var wg sync.WaitGroup
	for i, family := range families {
		i, family := i, family
		wg.Add(1)
		go func() {
			defer wg.Done()
			servers := make([]netip.AddrPort, 0, len(stunServers))
			for _, server := range stunServers {
				if server.Addr().Is4() == family.ipv4 {
					servers = append(servers, server)
				}
			}
			addrs, discoverErr := realm.Discover(ctx, family.conn, servers)
			results[i] = discoverResult{addrs: addrs, err: discoverErr}
		}()
	}
	wg.Wait()
	var surviving []*realmFamilyConn
	var union []netip.AddrPort
	var errs []error
	for i, family := range families {
		result := results[i]
		if result.err != nil {
			errs = append(errs, E.Cause(result.err, family.family))
			_ = family.conn.Close()
			continue
		}
		family.localAddresses = result.addrs
		surviving = append(surviving, family)
		union = append(union, result.addrs...)
	}
	if len(surviving) == 0 {
		return nil, nil, E.Cause(E.Errors(errs...), "realm STUN discovery")
	}
	return surviving, union, nil
}

func (c *Client) realmRacePunch(
	ctx context.Context,
	families []*realmFamilyConn,
	peerAddresses []netip.AddrPort,
	metadata realm.PunchMetadata,
) (*realmFamilyConn, realm.PunchResult, error) {
	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()
	type outcome struct {
		family *realmFamilyConn
		result realm.PunchResult
		err    error
	}
	out := make(chan outcome, len(families))
	for _, family := range families {
		family := family
		go func() {
			peers := make([]netip.AddrPort, 0, len(peerAddresses))
			for _, peer := range peerAddresses {
				if peer.Addr().Is4() == family.ipv4 {
					peers = append(peers, peer)
				}
			}
			punchResult, punchErr := realm.Punch(raceCtx, family.conn, peers, metadata)
			out <- outcome{family: family, result: punchResult, err: punchErr}
		}()
	}
	var errs []error
	for pending := len(families); pending > 0; pending-- {
		result := <-out
		if result.err == nil {
			for _, family := range families {
				if family != result.family {
					_ = family.conn.Close()
				}
			}
			return result.family, result.result, nil
		}
		errs = append(errs, E.Cause(result.err, result.family.family))
	}
	for _, family := range families {
		_ = family.conn.Close()
	}
	return nil, realm.PunchResult{}, E.Cause(E.Errors(errs...), "realm punch")
}

func (c *Client) authenticateAndWrap(ctx context.Context, packetDialer qtls.PacketDialer, serverAddr M.Socksaddr) (*clientQUICConnection, error) {
	_packetDialer := packetDialer // make a copy
	packetDialer = qtls.PacketDialerFunc(func(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
		pc, err := _packetDialer.ListenPacket(ctx, network, address, rAddrPort)
		if err != nil {
			return nil, err
		}
		if c.geckoPassword != "" {
			pc = NewGeckoConn(pc, []byte(c.geckoPassword), c.geckoMinPacketSize, c.geckoMaxPacketSize)
		} else if c.salamanderPassword != "" {
			pc = NewSalamanderConn(pc, []byte(c.salamanderPassword))
		}
		return pc, nil
	})

	packetConn, quicConn, err := c.quicDialer.DialContext(ctx, serverAddr.String(), packetDialer, c.tlsConfig, c.quicConfig, true)
	if err != nil {
		return nil, err
	}

	http3Transport := &http3.Transport{
		TLSClientConfig: c.tlsConfig,
		QUICConfig:      c.quicConfig,
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return quicConn, nil
		},
	}
	request := &http.Request{
		Method: http.MethodPost,
		URL: &url.URL{
			Scheme: "https",
			Host:   protocol.URLHost,
			Path:   protocol.URLPath,
		},
		Header: make(http.Header),
	}
	protocol.AuthRequestToHeader(request.Header, protocol.AuthRequest{Auth: c.password, Rx: c.receiveBPS})
	if c.enableZeroRTT {
		return c.authenticateAndWrapZeroRTT(ctx, packetConn, quicConn, http3Transport, request)
	}
	response, err := http3Transport.RoundTrip(request.WithContext(ctx))
	if err != nil {
		_ = quicConn.CloseWithError(0, "")
		_ = packetConn.Close()
		return nil, err
	}
	response.Body.Close()
	if response.StatusCode != protocol.StatusAuthOK {
		_ = quicConn.CloseWithError(0, "")
		_ = packetConn.Close()
		return nil, E.New("authentication failed, status code: ", response.StatusCode)
	}
	authResponse := protocol.AuthResponseFromHeader(response.Header)
	c.applyAuthCongestion(quicConn, authResponse)
	conn := &clientQUICConnection{
		quicConn:   quicConn,
		rawConn:    packetConn,
		connDone:   make(chan struct{}),
		udpConnMap: make(map[uint32]*udpPacketConn),
	}
	conn.udpDisabled.Store(!authResponse.UDPEnabled)
	if !c.udpDisabled {
		go c.loopMessages(conn)
	}
	go func() {
		<-quicConn.Context().Done()
		conn.closeWithError(context.Cause(quicConn.Context()))
	}()
	if c.hopInterval > 0 {
		go c.hopLoop(conn)
	}
	return conn, nil
}

func (c *Client) applyAuthCongestion(quicConn *quic.Conn, authResponse protocol.AuthResponse) {
	actualTx := authResponse.Rx
	if actualTx == 0 || actualTx > c.sendBPS {
		actualTx = c.sendBPS
	}
	if !authResponse.RxAuto && actualTx > 0 {
		quicConn.SetCongestionControl(hyCC.NewBrutalSender(actualTx, c.brutalDebug, c.logger))
	} else {
		if c.setBBRCongestion != nil {
			c.setBBRCongestion(quicConn)
		}
	}
}

const maxZeroRTTReplayBytes = 64 * 1024

func (c *Client) authenticateAndWrapZeroRTT(ctx context.Context, packetConn net.PacketConn, quicConn *quic.Conn, http3Transport *http3.Transport, request *http.Request) (*clientQUICConnection, error) {
	sendAuth := func(authCtx context.Context, h3Conn *http3.ClientConn) (*http3.RequestStream, error) {
		reqStream, err := h3Conn.OpenRequestStream(authCtx)
		if err != nil {
			return nil, err
		}
		if err := reqStream.SendRequestHeader(request); err != nil {
			return nil, err
		}
		if err := reqStream.Close(); err != nil {
			return nil, err
		}
		return reqStream, nil
	}

	wasEarly := false
	select {
	case <-quicConn.HandshakeComplete():
	default:
		wasEarly = true
	}

	h3Conn := http3Transport.NewClientConn(quicConn)
	reqStream, err := sendAuth(ctx, h3Conn)
	if errors.Is(err, quic.Err0RTTRejected) {
		quicConn, err = quicConn.NextConnection(ctx)
		if err == nil {
			wasEarly = false
			h3Conn = http3Transport.NewClientConn(quicConn)
			reqStream, err = sendAuth(ctx, h3Conn)
		}
	}
	if err != nil {
		_ = quicConn.CloseWithError(0, "")
		_ = packetConn.Close()
		return nil, err
	}

	conn := &clientQUICConnection{
		quicConn:   quicConn,
		rawConn:    packetConn,
		connDone:   make(chan struct{}),
		udpConnMap: make(map[uint32]*udpPacketConn),
	}
	if wasEarly {
		conn.authDone = make(chan struct{})
	}

	if !wasEarly {
		response, err := reqStream.ReadResponse()
		if err != nil {
			_ = quicConn.CloseWithError(0, "")
			_ = packetConn.Close()
			return nil, err
		}
		response.Body.Close()
		if response.StatusCode != protocol.StatusAuthOK {
			_ = quicConn.CloseWithError(0, "")
			_ = packetConn.Close()
			return nil, E.New("authentication failed, status code: ", response.StatusCode)
		}
		authResponse := protocol.AuthResponseFromHeader(response.Header)
		c.applyAuthCongestion(quicConn, authResponse)
		conn.udpDisabled.Store(!authResponse.UDPEnabled)
	}

	if !c.udpDisabled {
		go c.loopMessages(conn)
	}
	go func() {
		<-quicConn.Context().Done()
		conn.closeWithError(context.Cause(quicConn.Context()))
	}()
	if len(c.serverPorts) > 0 && (c.hopInterval > 0 || c.hopNoReplyTimeout > 0 || c.hopPreferPort != 0) {
		go c.hopLoop(conn)
	}

	if wasEarly {
		go func(qconn *quic.Conn, rs *http3.RequestStream) {
			var response *http.Response
			var err error
			select {
			case <-qconn.HandshakeComplete():
			case <-qconn.Context().Done():
				err = context.Cause(qconn.Context())
			}
			if err == nil {
				if qconn.ConnectionState().Used0RTT {
					response, err = rs.ReadResponse()
				} else {
					retryCtx, cancel := context.WithTimeout(qconn.Context(), 15*time.Second)
					defer cancel()
					qconn, err = qconn.NextConnection(retryCtx)
					if err == nil {
						rs, err = sendAuth(retryCtx, http3Transport.NewClientConn(qconn))
					}
					if err == nil {
						response, err = rs.ReadResponse()
					}
				}
			}
			if err != nil {
				conn.finishAuth(err)
				conn.closeWithError(err)
				return
			}
			response.Body.Close()
			if response.StatusCode != protocol.StatusAuthOK {
				authErr := E.New("authentication failed, status code: ", response.StatusCode)
				conn.finishAuth(authErr)
				conn.closeWithError(authErr)
				return
			}
			authResponse := protocol.AuthResponseFromHeader(response.Header)
			c.applyAuthCongestion(qconn, authResponse)
			conn.udpDisabled.Store(!authResponse.UDPEnabled)
			conn.finishAuth(nil)
		}(quicConn, reqStream)
	}

	return conn, nil
}

func (c *Client) DialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	conn, err := c.offer(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := conn.quicConn.OpenStream()
	if err != nil && errors.Is(err, quic.Err0RTTRejected) && conn.authDone != nil {
		select {
		case <-conn.authDone:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if conn.authErr != nil {
			return nil, conn.authErr
		}
		stream, err = conn.quicConn.OpenStream()
	}
	if err != nil {
		return nil, err
	}
	var earlyConn *clientQUICConnection
	if !conn.isAuthDone() {
		earlyConn = conn
	}
	return &clientConn{
		Stream:      stream,
		destination: destination,
		earlyConn:   earlyConn,
	}, nil
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	if c.udpDisabled {
		return nil, os.ErrInvalid
	}
	conn, err := c.offer(ctx)
	if err != nil {
		return nil, err
	}
	if conn.authDone != nil {
		select {
		case <-conn.authDone:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if conn.authErr != nil {
			return nil, conn.authErr
		}
	}
	if conn.udpDisabled.Load() {
		return nil, E.New("UDP disabled by server")
	}
	var sessionID uint32
	clientPacketConn := newUDPPacketConn(c.ctx, conn.quicConn, func() {
		conn.udpAccess.Lock()
		delete(conn.udpConnMap, sessionID)
		conn.udpAccess.Unlock()
	}, c.udpMTU)
	conn.udpAccess.Lock()
	select {
	case <-conn.connDone:
		conn.udpAccess.Unlock()
		return nil, E.Errors(conn.connErr, os.ErrClosed)
	default:
	}
	sessionID = conn.udpSessionID
	conn.udpSessionID++
	conn.udpConnMap[sessionID] = clientPacketConn
	conn.udpAccess.Unlock()
	clientPacketConn.sessionID = sessionID
	return clientPacketConn, nil
}

func (c *Client) CloseWithError(err error) error {
	c.connAccess.Lock()
	conn := c.conn
	c.conn = nil
	pending := c.pending
	if pending != nil {
		pending.discarded = true
		pending.cause = err
	}
	c.connAccess.Unlock()

	if pending != nil {
		pending.cancel(err)
	}
	if conn != nil {
		conn.closeWithError(err)
	}
	return nil
}

type clientOffer struct {
	done      chan struct{}
	cancel    func(error)
	conn      *clientQUICConnection
	err       error
	discarded bool
	cause     error
}

type clientQUICConnection struct {
	quicConn     *quic.Conn
	rawConn      io.Closer
	closeOnce    sync.Once
	connDone     chan struct{}
	connErr      error
	authDone     chan struct{}
	authErr      error
	authOnce     sync.Once
	udpDisabled  atomic.Bool
	udpAccess    sync.RWMutex
	udpConnMap   map[uint32]*udpPacketConn
	udpSessionID uint32
}

func (c *clientQUICConnection) finishAuth(err error) {
	if c.authDone == nil {
		return
	}
	c.authOnce.Do(func() {
		c.authErr = err
		close(c.authDone)
	})
}

func (c *clientQUICConnection) isAuthDone() bool {
	if c.authDone == nil {
		return true
	}
	select {
	case <-c.authDone:
		return true
	default:
		return false
	}
}

func (c *clientQUICConnection) active() bool {
	select {
	case <-c.quicConn.Context().Done():
		return false
	default:
	}
	select {
	case <-c.connDone:
		return false
	default:
	}
	return true
}

func (c *clientQUICConnection) closeWithError(err error) {
	c.finishAuth(err)
	c.closeOnce.Do(func() {
		c.connErr = err
		c.udpAccess.Lock()
		close(c.connDone)
		udpConnMap := c.udpConnMap
		c.udpConnMap = make(map[uint32]*udpPacketConn)
		c.udpAccess.Unlock()
		for _, udpConn := range udpConnMap {
			udpConn.closeWithError(err)
		}
		_ = c.quicConn.CloseWithError(0, "")
		_ = c.rawConn.Close()
	})
}

type clientConn struct {
	*quic.Stream
	destination    M.Socksaddr
	requestWritten bool
	responseRead   bool

	mu            sync.Mutex
	writeMu       sync.Mutex
	earlyConn     *clientQUICConnection
	earlyBuf      []byte
	earlyOverflow bool
}

func (c *clientConn) NeedHandshake() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.requestWritten
}

func (c *clientConn) replayAfter0RTTRejected(origStream *quic.Stream) error {
	c.mu.Lock()
	if c.Stream != origStream {
		c.mu.Unlock()
		return nil
	}
	ec := c.earlyConn
	c.mu.Unlock()
	if ec == nil {
		return quic.Err0RTTRejected
	}
	if ec.authDone != nil {
		<-ec.authDone
		if ec.authErr != nil {
			return ec.authErr
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Stream != origStream {
		return nil
	}
	if c.earlyOverflow {
		c.earlyConn = nil
		c.earlyBuf = nil
		return quic.Err0RTTRejected
	}
	newStream, err := ec.quicConn.OpenStream()
	if err != nil {
		return err
	}
	if len(c.earlyBuf) > 0 {
		if _, err := newStream.Write(c.earlyBuf); err != nil {
			newStream.CancelRead(0)
			newStream.CancelWrite(0)
			return err
		}
	}
	c.Stream = newStream
	c.earlyConn = nil
	c.earlyBuf = nil
	return nil
}

func (c *clientConn) Read(p []byte) (n int, err error) {
	c.mu.Lock()
	s := c.Stream
	hasEarly := c.earlyConn != nil
	respRead := c.responseRead
	c.mu.Unlock()

	if respRead {
		n, err = s.Read(p)
		return n, baderror.WrapQUIC(err)
	}
	status, errorMessage, err := protocol.ReadTCPResponse(s)
	if err != nil && hasEarly && errors.Is(err, quic.Err0RTTRejected) {
		c.writeMu.Lock()
		replayErr := c.replayAfter0RTTRejected(s)
		if replayErr != nil {
			c.writeMu.Unlock()
			return 0, baderror.WrapQUIC(replayErr)
		}
		c.mu.Lock()
		s = c.Stream
		c.mu.Unlock()
		c.writeMu.Unlock()
		status, errorMessage, err = protocol.ReadTCPResponse(s)
	}
	if err != nil {
		return 0, baderror.WrapQUIC(err)
	}
	if !status {
		err = E.New("remote error: ", errorMessage)
		return
	}
	c.mu.Lock()
	c.responseRead = true
	c.earlyConn = nil
	c.earlyBuf = nil
	c.mu.Unlock()
	n, err = s.Read(p)
	return n, baderror.WrapQUIC(err)
}

func (c *clientConn) Write(p []byte) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var data []byte
	c.mu.Lock()
	needReq := !c.requestWritten
	if needReq {
		c.requestWritten = true
	}
	c.mu.Unlock()

	if needReq {
		buffer := protocol.WriteTCPRequest(c.destination.String(), p)
		data = append([]byte(nil), buffer.Bytes()...)
		buffer.Release()
	} else {
		data = p
	}

	c.mu.Lock()
	if c.earlyConn != nil {
		if len(c.earlyBuf)+len(data) <= maxZeroRTTReplayBytes {
			c.earlyBuf = append(c.earlyBuf, data...)
		} else {
			c.earlyOverflow = true
		}
	}
	s := c.Stream
	hasEarly := c.earlyConn != nil
	c.mu.Unlock()

	_, err = s.Write(data)
	if err != nil && hasEarly && errors.Is(err, quic.Err0RTTRejected) {
		if replayErr := c.replayAfter0RTTRejected(s); replayErr != nil {
			return 0, baderror.WrapQUIC(replayErr)
		}
		return len(p), nil
	}
	if err != nil {
		return 0, baderror.WrapQUIC(err)
	}
	return len(p), nil
}

func (c *clientConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *clientConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *clientConn) Close() error {
	c.mu.Lock()
	s := c.Stream
	c.mu.Unlock()
	s.CancelRead(0)
	err := s.Close()
	// quic-go's Stream.Close does not unblock a Write blocked on flow control,
	// but a past write deadline does; buffered data and the FIN are unaffected.
	s.SetWriteDeadline(time.Now())
	return err
}

func (c *clientConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	s := c.Stream
	c.mu.Unlock()
	return s.SetDeadline(t)
}

func (c *clientConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	s := c.Stream
	c.mu.Unlock()
	return s.SetReadDeadline(t)
}

func (c *clientConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	s := c.Stream
	c.mu.Unlock()
	return s.SetWriteDeadline(t)
}
