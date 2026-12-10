//go:build linux

package ike

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeIPCommand(t *testing.T) (command string, log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "ip.log")
	command = filepath.Join(dir, "ip")
	script := "#!/bin/sh\necho \"$@\" >> " + log + "\n"
	if err := os.WriteFile(command, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return command, log
}

func readIPLog(t *testing.T, log string) []string {
	t.Helper()
	data, err := os.ReadFile(log)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func mediaRouteHandle(command string) *linuxUserspaceHandle {
	return &linuxUserspaceHandle{
		ipCommand: command,
		config: ChildSAConfig{
			Name:           "vocat0",
			InboundSPI:     0x12345678,
			InnerLocalIPv4: net.IPv4(10, 1, 2, 3),
			PCSCF:          []net.IP{net.IPv4(10, 200, 0, 1)},
			ResponderSelectors: []trafficSelector{{
				StartIP: net.IPv4(10, 0, 0, 0).To4(), EndIP: net.IPv4(10, 255, 255, 255).To4(),
			}},
		},
	}
}

func TestAllowMediaPeerRoutesGatewayAndReleasesOnLastCall(t *testing.T) {
	command, log := fakeIPCommand(t)
	handle := mediaRouteHandle(command)
	peer := net.IPv4(10, 9, 8, 7)

	first, err := handle.AllowMediaPeer(context.Background(), peer)
	if err != nil {
		t.Fatal(err)
	}
	second, err := handle.AllowMediaPeer(context.Background(), peer)
	if err != nil {
		t.Fatal(err)
	}
	lines := readIPLog(t, log)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "-4 route replace table 305419896 10.9.8.7/32 dev vocat0 src 10.1.2.3") {
		t.Fatalf("install commands = %q", lines)
	}
	first()
	first() // idempotent
	if lines := readIPLog(t, log); len(lines) != 1 {
		t.Fatalf("route removed while a second call still uses it: %q", lines)
	}
	second()
	lines = readIPLog(t, log)
	if len(lines) != 2 || lines[1] != "-4 route delete table 305419896 10.9.8.7/32 dev vocat0" {
		t.Fatalf("release commands = %q", lines)
	}
}

func TestAllowMediaPeerSkipsPCSCFAndRejectsOutsideSelectors(t *testing.T) {
	command, log := fakeIPCommand(t)
	handle := mediaRouteHandle(command)
	release, err := handle.AllowMediaPeer(context.Background(), net.IPv4(10, 200, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	release()
	if _, err := handle.AllowMediaPeer(context.Background(), net.IPv4(192, 0, 2, 1)); err == nil {
		t.Fatal("peer outside the responder selectors was routed")
	}
	if lines := readIPLog(t, log); len(lines) != 0 {
		t.Fatalf("unexpected ip commands: %q", lines)
	}
}

func TestCleanupNetworkRemovesRemainingMediaRoutes(t *testing.T) {
	command, log := fakeIPCommand(t)
	handle := mediaRouteHandle(command)
	release, err := handle.AllowMediaPeer(context.Background(), net.IPv4(10, 9, 8, 7))
	if err != nil {
		t.Fatal(err)
	}
	if err := handle.cleanupNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	release() // the call ends after the tunnel; nothing is left to remove
	lines := readIPLog(t, log)
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "-4 route delete table 305419896 10.9.8.7/32") {
		t.Fatalf("commands = %q", lines)
	}
}
