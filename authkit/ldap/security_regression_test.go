package ldap

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestLDAPRejectsLoopbackMetadataBufferedStartTLSAndHugeBER(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Metadata & loopback blocked by default.
	for _, host := range []string{"169.254.169.254", "127.0.0.1"} {
		err := TestConnection(ctx, Config{Host: host, Port: 389, StartTLS: true, BaseDN: "dc=x"})
		if err == nil || !strings.Contains(err.Error(), "SSRF") {
			t.Fatalf("host %q expected SSRF block, got %v", host, err)
		}
	}

	// 2. Oversized BER length header rejected without huge allocation.
	hugeHdr := []byte{0x30, 0x84, 0x01, 0x00, 0x00, 0x00} // 16 MiB > 1 MiB limit
	if _, _, err := readBERPacket(bytes.NewReader(hugeHdr)); err == nil {
		t.Fatal("oversized BER packet accepted")
	}

	// 3. StartTLS with pipelined plaintext bytes buffered after ExtendedResponse must be rejected.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _ = readBERPacket(c)
		// Send StartTLS success response PLUS injected trailing plaintext bytes in one write.
		var resp, body, msg bytes.Buffer
		body.Write(berEnum(0))
		body.Write(berOctetString(""))
		body.Write(berOctetString(""))
		msg.Write(berInteger(1))
		msg.Write(berWrap(0x78, body.Bytes()))
		resp.Write(berWrap(0x30, msg.Bytes()))
		resp.WriteString("INJECTED_PLAINTEXT")
		_, _ = c.Write(resp.Bytes())
		time.Sleep(100 * time.Millisecond)
	}()

	err = TestConnection(ctx, Config{
		Host:          "127.0.0.1",
		Port:          ln.Addr().(*net.TCPAddr).Port,
		StartTLS:      true,
		BaseDN:        "dc=test",
		AllowLoopback: true,
	})
	if err == nil || !strings.Contains(err.Error(), "buffered") {
		t.Fatalf("StartTLS pipelined plaintext expected buffered error, got %v", err)
	}
}
