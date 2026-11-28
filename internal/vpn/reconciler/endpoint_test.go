package reconciler

import (
	"net"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Only a public address is kept, without the port: behind the demux the pod sees an internal address, which is never recorded.
func TestPeerEndpoint(t *testing.T) {
	for in, want := range map[string]string{"198.51.100.7": "198.51.100.7", "10.244.1.9": "", "100.64.1.1": "", "127.0.0.1": ""} {
		if got := peerEndpoint(wgtypes.Peer{Endpoint: &net.UDPAddr{IP: net.ParseIP(in), Port: 51820}}); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
	if peerEndpoint(wgtypes.Peer{}) != "" {
		t.Error("no endpoint must give an empty address")
	}
}
