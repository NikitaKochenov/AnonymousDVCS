package main

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/libp2p/go-libp2p/core/network"
)

// handleStream handles the greeting protocol (/myapp/1.0.0).
// Kept for basic connectivity testing — not part of the DVCS logic.
func handleStream(s network.Stream) {
	defer s.Close()

	remotePeer := s.Conn().RemotePeer()
	fmt.Printf("\n[stream] incoming stream from %s\n> ", remotePeer.String())

	rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))

	_, _ = rw.WriteString("hello from " + s.Conn().LocalPeer().String() + "\n")
	_ = rw.Flush()

	msg, err := rw.ReadString('\n')
	if err == nil {
		fmt.Printf("[stream] received: %s\n> ", strings.TrimSpace(msg))
	}
}
