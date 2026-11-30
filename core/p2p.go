package core

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
)

// Internet mode: peers find each other through a public mailbox (ntfy) whose
// messages are encrypted with a key derived from the code, learn their public
// addresses from public STUN servers, punch through NAT with UDP and talk over
// QUIC. No file data ever touches those services.

var (
	rendezvousBase = "https://ntfy.sh"
	stunServers    = []string{"stun.l.google.com:19302", "stun1.l.google.com:19302", "stun.cloudflare.com:3478"}
	testLoopback   bool // tests only
	lanDiscovery   = true
)

const p2pALPN = "pibu/1"

// ---------- STUN ----------

func stunRequest() []byte {
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:], 0x0001)
	binary.BigEndian.PutUint32(req[4:], 0x2112A442)
	rand.Read(req[8:])
	return req
}

func parseStun(b []byte) (string, bool) {
	if len(b) < 20 || binary.BigEndian.Uint16(b) != 0x0101 {
		return "", false
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if 20+n > len(b) {
		return "", false
	}
	attrs := b[20 : 20+n]
	for len(attrs) >= 4 {
		t := binary.BigEndian.Uint16(attrs)
		l := int(binary.BigEndian.Uint16(attrs[2:]))
		if 4+l > len(attrs) {
			break
		}
		v := attrs[4 : 4+l]
		if (t == 0x0020 || t == 0x0001) && l >= 8 {
			port := binary.BigEndian.Uint16(v[2:])
			xor := t == 0x0020
			if xor {
				port ^= 0x2112
			}
			var ip net.IP
			switch {
			case v[1] == 1:
				ip = append(net.IP{}, v[4:8]...)
			case v[1] == 2 && l >= 20:
				ip = append(net.IP{}, v[4:20]...)
			}
			if ip != nil {
				if xor {
					for i := range ip {
						ip[i] ^= b[4+i]
					}
				}
				return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), true
			}
		}
		adv := 4 + (l+3)&^3
		if adv > len(attrs) {
			break
		}
		attrs = attrs[adv:]
	}
	return "", false
}

func stunTargets() []net.Addr {
	var out []net.Addr
	for _, s := range stunServers {
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			continue
		}
		p, _ := strconv.Atoi(port)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		cancel()
		if err != nil {
			continue
		}
		var got4, got6 bool
		for _, ip := range ips {
			if ip.IP.To4() != nil && !got4 {
				out, got4 = append(out, &net.UDPAddr{IP: ip.IP, Port: p}), true
			} else if ip.IP.To4() == nil && !got6 {
				out, got6 = append(out, &net.UDPAddr{IP: ip.IP, Port: p}), true
			}
		}
	}
	return out
}

func stunReflexive(pc net.PacketConn, targets []net.Addr, d time.Duration) []string {
	req := stunRequest()
	for _, t := range targets {
		pc.WriteTo(req, t)
	}
	seen := map[string]bool{}
	var out []string
	buf := make([]byte, 1500)
	end := time.Now().Add(d)
	for time.Now().Before(end) && len(out) < len(targets) {
		pc.SetReadDeadline(end)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			break
		}
		if a, ok := parseStun(buf[:n]); ok && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	pc.SetReadDeadline(time.Time{})
	return out
}

func localCandidates(port int) []string {
	var out []string
	for _, ip := range localAddrs() {
		out = append(out, net.JoinHostPort(ip, strconv.Itoa(port)))
	}
	if ifs, err := net.Interfaces(); err == nil {
		for _, ifc := range ifs {
			if ifc.Flags&net.FlagUp == 0 {
				continue
			}
			as, _ := ifc.Addrs()
			for _, a := range as {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil && n.IP.IsGlobalUnicast() && !n.IP.IsPrivate() {
					out = append(out, net.JoinHostPort(n.IP.String(), strconv.Itoa(port)))
				}
			}
		}
	}
	if testLoopback {
		out = append(out, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}
	return out
}

func gatherCandidates(pc net.PacketConn, targets []net.Addr) []string {
	port := pc.LocalAddr().(*net.UDPAddr).Port
	seen := map[string]bool{}
	var out []string
	for _, c := range append(localCandidates(port), stunReflexive(pc, targets, 1500*time.Millisecond)...) {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// ---------- rendezvous mailbox ----------

type rvMsg struct {
	R string   `json:"r"` // h = host, g = guest
	C []string `json:"c"`
	T int64    `json:"t"`
	I string   `json:"i"`
}

type rendezvous struct {
	base, topic string
	aead        cipher.AEAD
	hc          *http.Client
}

func newRendezvous(code string) (*rendezvous, error) {
	dk, err := pbkdf2.Key(sha256.New, code, []byte("pibu-p2p-v1"), 300000, 64)
	if err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(dk[32:])
	g, _ := cipher.NewGCM(blk)
	return &rendezvous{base: rendezvousBase, topic: "pibu-" + hex.EncodeToString(dk[:16]), aead: g,
		hc: &http.Client{Timeout: 8 * time.Second}}, nil
}

func (r *rendezvous) publish(role string, cands []string) error {
	id := make([]byte, 6)
	rand.Read(id)
	plain, _ := json.Marshal(rvMsg{R: role, C: cands, T: time.Now().Unix(), I: hex.EncodeToString(id)})
	nonce := make([]byte, r.aead.NonceSize())
	rand.Read(nonce)
	body := base64.RawURLEncoding.EncodeToString(r.aead.Seal(nonce, nonce, plain, nil))
	resp, err := r.hc.Post(r.base+"/"+r.topic, "text/plain", strings.NewReader(body))
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return errors.New("mailbox: " + resp.Status)
	}
	return nil
}

// poll returns every valid message from the last 15 minutes (oldest first).
func (r *rendezvous) poll() ([]rvMsg, error) {
	resp, err := r.hc.Get(r.base + "/" + r.topic + "/json?poll=1&since=15m")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, errors.New("mailbox: " + resp.Status)
	}
	var out []rvMsg
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var ev struct {
			Event   string `json:"event"`
			Message string `json:"message"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil || ev.Event != "message" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(ev.Message))
		if err != nil || len(raw) < r.aead.NonceSize()+16 {
			continue
		}
		ns := r.aead.NonceSize()
		plain, err := r.aead.Open(nil, raw[:ns], raw[ns:], nil)
		if err != nil {
			continue
		}
		var m rvMsg
		if json.Unmarshal(plain, &m) == nil && time.Since(time.Unix(m.T, 0)) < 15*time.Minute {
			out = append(out, m)
		}
	}
	return out, nil
}

// ---------- QUIC as a net.Conn ----------

type quicNetConn struct {
	c *quic.Conn
	s *quic.Stream
}

func (q *quicNetConn) Read(b []byte) (int, error)         { return q.s.Read(b) }
func (q *quicNetConn) Write(b []byte) (int, error)        { return q.s.Write(b) }
func (q *quicNetConn) LocalAddr() net.Addr                { return q.c.LocalAddr() }
func (q *quicNetConn) RemoteAddr() net.Addr               { return q.c.RemoteAddr() }
func (q *quicNetConn) SetDeadline(t time.Time) error      { return q.s.SetDeadline(t) }
func (q *quicNetConn) SetReadDeadline(t time.Time) error  { return q.s.SetReadDeadline(t) }
func (q *quicNetConn) SetWriteDeadline(t time.Time) error { return q.s.SetWriteDeadline(t) }
func (q *quicNetConn) Close() error {
	q.s.CancelRead(0)
	q.s.Close()
	return q.c.CloseWithError(0, "")
}

func quicConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                8 * time.Second,
		HandshakeIdleTimeout:           10 * time.Second,
		InitialStreamReceiveWindow:     4 << 20,
		MaxStreamReceiveWindow:         32 << 20,
		InitialConnectionReceiveWindow: 8 << 20,
		MaxConnectionReceiveWindow:     64 << 20,
	}
}

func serverTLS() *tls.Config {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pibu"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos: []string{p2pALPN}, MinVersion: tls.VersionTLS13}
}

func clientTLS() *tls.Config {
	// authenticity comes from the code-based handshake that runs inside the stream
	return &tls.Config{InsecureSkipVerify: true, NextProtos: []string{p2pALPN}, ServerName: "pibu", MinVersion: tls.VersionTLS13}
}

type closeFn func() error

func (f closeFn) Close() error { return f() }

// ---------- host (sender) ----------

func (a *App) p2pHost(s *Session, code string, onConn func(net.Conn)) {
	rv, err := newRendezvous(code)
	if err != nil {
		return
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return
	}
	s.addCloser(pc)
	targets := stunTargets()
	cands := gatherCandidates(pc, targets)
	tr := &quic.Transport{Conn: pc}
	ln, err := tr.Listen(serverTLS(), quicConfig())
	if err != nil {
		return
	}
	s.addCloser(ln)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-s.cancel; cancel() }()

	go func() {
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				st, err := c.AcceptStream(ctx)
				if err != nil {
					c.CloseWithError(1, "")
					return
				}
				st.SetReadDeadline(time.Now().Add(15 * time.Second))
				var hello [1]byte
				if _, err := io.ReadFull(st, hello[:]); err != nil {
					c.CloseWithError(1, "")
					return
				}
				st.SetReadDeadline(time.Time{})
				onConn(&quicNetConn{c, st})
			}()
		}
	}()

	publish := func() { rv.publish("h", cands) }
	publish()
	seen := map[string]bool{}
	last, ka := time.Now(), time.Now()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.cancel:
			return
		case <-t.C:
		}
		if msgs, err := rv.poll(); err == nil {
			for _, m := range msgs {
				if m.R == "g" && !seen[m.I] {
					seen[m.I] = true
					go punch(ctx, pc, m.C)
				}
			}
		}
		if time.Since(ka) > 20*time.Second && len(targets) > 0 { // keep the NAT mapping alive
			pc.WriteTo(stunRequest(), targets[0])
			ka = time.Now()
		}
		if time.Since(last) > 60*time.Second {
			publish()
			last = time.Now()
		}
	}
}

// punch sends small packets to the guest so our NAT lets its QUIC handshake in.
func punch(ctx context.Context, pc net.PacketConn, cands []string) {
	var addrs []net.Addr
	for _, c := range cands {
		if ap, err := net.ResolveUDPAddr("udp", c); err == nil {
			addrs = append(addrs, ap)
		}
	}
	end := time.Now().Add(15 * time.Second)
	for time.Now().Before(end) && ctx.Err() == nil {
		for _, a := range addrs {
			pc.WriteTo([]byte("PIBU-PUNCH"), a)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// ---------- guest (receiver) ----------

var errP2PNotFound = errors.New("p2p: sender not found")

func (a *App) p2pDial(s *Session, code string) (net.Conn, error) {
	rv, err := newRendezvous(code)
	if err != nil {
		return nil, err
	}
	var hostC []string
	var hostT int64
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		if msgs, err := rv.poll(); err == nil {
			for _, m := range msgs {
				if m.R == "h" && m.T >= hostT {
					hostC, hostT = m.C, m.T
				}
			}
		}
		if len(hostC) > 0 {
			break
		}
		select {
		case <-s.cancel:
			return nil, errCancelled
		case <-time.After(700 * time.Millisecond):
		}
	}
	if len(hostC) == 0 {
		return nil, errP2PNotFound
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return nil, err
	}
	s.addCloser(pc)
	mine := gatherCandidates(pc, stunTargets())
	if err := rv.publish("g", mine); err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: pc}
	s.addCloser(closeFn(tr.Close))

	dctx, dcancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer dcancel()
	go func() {
		select {
		case <-s.cancel:
			dcancel()
		case <-dctx.Done():
		}
	}()
	if len(hostC) > 8 {
		hostC = hostC[:8]
	}
	type res struct {
		c   *quic.Conn
		err error
	}
	ch := make(chan res, len(hostC))
	started := 0
	for _, h := range hostC {
		ap, err := net.ResolveUDPAddr("udp", h)
		if err != nil {
			continue
		}
		started++
		go func() {
			c, err := tr.Dial(dctx, ap, clientTLS(), quicConfig())
			ch <- res{c, err}
		}()
	}
	var win *quic.Conn
	for i := 0; i < started; i++ {
		r := <-ch
		if r.err != nil {
			continue
		}
		if win == nil {
			win = r.c
			dcancel()
		} else {
			r.c.CloseWithError(0, "")
		}
	}
	if win == nil {
		return nil, errP2PNotFound
	}
	st, err := win.OpenStreamSync(context.Background())
	if err != nil {
		win.CloseWithError(1, "")
		return nil, err
	}
	if _, err := st.Write([]byte{0}); err != nil {
		win.CloseWithError(1, "")
		return nil, err
	}
	return &quicNetConn{win, st}, nil
}

var _ = url.Parse
