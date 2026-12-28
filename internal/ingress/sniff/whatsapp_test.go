package sniff

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/w0ven/5gpn-next/internal/egress"
	"github.com/w0ven/5gpn-next/internal/ingress/hint"
	"github.com/w0ven/5gpn-next/internal/policy"
)

type chatDialer struct {
	target string
	conn   net.Conn
}

func (d *chatDialer) Name() string  { return "meta-node" }
func (d *chatDialer) HasIPv6() bool { return false }
func (d *chatDialer) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	d.target = addr
	return d.conn, nil
}

type partialNoiseConn struct {
	net.Conn
	prefix *strings.Reader
}

func (c *partialNoiseConn) Read(b []byte) (int, error) {
	if c.prefix.Len() == 0 {
		return 0, os.ErrDeadlineExceeded
	}
	return c.prefix.Read(b)
}

func TestIncompleteNoiseNeverUsesGenericHint(t *testing.T) {
	for _, prefix := range []string{"W", "WA", "WA\x06", "E", "ED", "ED\x00"} {
		cli, srv := net.Pipe()
		s := &Server{HintLookup: func(string, func(string) bool) (string, bool) {
			t.Errorf("不完整的 %x 不应使用 DNS 回退", prefix)
			return "", false
		}}
		s.handle(context.Background(), &partialNoiseConn{srv, strings.NewReader(prefix)}, true)
		cli.Close()
		if s.NoHost.Load() != 1 {
			t.Errorf("未拒绝 %x", prefix)
		}
	}
}

func TestWhatsAppNoiseRouting(t *testing.T) {
	eng := policy.New()
	if err := eng.AddRule(policy.Rule{Kind: policy.KindDomainSuffix, Value: "whatsapp.net", Action: policy.ActionProxy, Egress: "meta-node"}); err != nil {
		t.Fatal(err)
	}
	eng.SetFinal(policy.ActionBlock, "")
	for _, tc := range []struct {
		name, prefix, chat, want string
	}{
		{"ED", "ED\x00\x01", "g.whatsapp.net", "g.whatsapp.net:443"},
		{"WA", "WA\x06\x03", "e16.whatsapp.net", "e16.whatsapp.net:443"},
		{"no chat", "WA\x06\x03", "", ""},
		{"unrelated", "ED\x00\x01", "notg.whatsapp.net", ""},
		{"other protocol", "data!", "g.whatsapp.net", "mmg.whatsapp.net:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli, srv := net.Pipe()
			up, peer := net.Pipe()
			defer cli.Close()
			defer up.Close()
			defer peer.Close()
			deadline := time.Now().Add(3 * time.Second)
			_ = cli.SetDeadline(deadline)
			_ = peer.SetDeadline(deadline)
			hints := hint.New()
			client := clientIP(srv.RemoteAddr())
			hints.Add("other-client", "e1.whatsapp.net")
			hints.Add(client, tc.chat)
			hints.Add(client, "mmg.whatsapp.net")
			d := &chatDialer{conn: up}
			reg := egress.NewRegistry()
			reg.Register(d)
			s := &Server{
				Policy:     func() *policy.Engine { return eng },
				Egress:     func() *egress.Registry { return reg },
				HintLookup: hints.LookupMatching,
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.handle(context.Background(), srv, true)
			}()
			for _, segment := range []string{tc.prefix[:2], tc.prefix[2:]} {
				if _, err := io.WriteString(cli, segment); err != nil {
					t.Fatal(err)
				}
			}
			if tc.want != "" {
				buf := make([]byte, len(tc.prefix))
				if _, err := io.ReadFull(peer, buf); err != nil || string(buf) != tc.prefix {
					t.Fatalf("首包=%x, err=%v", buf, err)
				}
			}
			cli.Close()
			peer.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("转发未结束")
			}
			if d.target != tc.want || (tc.want == "" && s.NoHost.Load() != 1) {
				t.Fatalf("目标=%q, want %q, NoHost=%d", d.target, tc.want, s.NoHost.Load())
			}
		})
	}
}
