package ldap

import (
	"bytes"
	"errors"
	"io"

	"github.com/fastabc/fastkit/iox"
)

// --- BER Primitives ---

func berWrap(tag byte, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(tag)
	writeBERLength(&buf, len(payload))
	buf.Write(payload)
	return buf.Bytes()
}

func berInteger(v int) []byte { return berWrap(0x02, encodeInt(v)) }
func berEnum(v int) []byte    { return berWrap(0x0a, encodeInt(v)) }
func berBool(b bool) []byte {
	if b {
		return []byte{0x01, 0x01, 0xff}
	}
	return []byte{0x01, 0x01, 0x00}
}
func berOctetString(s string) []byte { return berWrap(0x04, []byte(s)) }

func encodeInt(v int) []byte {
	if v == 0 {
		return []byte{0}
	}
	var out []byte
	for v > 0 {
		out = append([]byte{byte(v & 0xff)}, out...)
		v >>= 8
	}
	if out[0]&0x80 != 0 {
		out = append([]byte{0}, out...)
	}
	return out
}

func decodeInt(b []byte) int {
	v := 0
	for _, c := range b {
		v = (v << 8) | int(c)
	}
	return v
}

func writeBERLength(buf *bytes.Buffer, n int) {
	if n < 0x80 {
		buf.WriteByte(byte(n))
		return
	}
	var lenBytes []byte
	for t := n; t > 0; t >>= 8 {
		lenBytes = append([]byte{byte(t & 0xff)}, lenBytes...)
	}
	buf.WriteByte(byte(0x80 | len(lenBytes)))
	buf.Write(lenBytes)
}

func readBERPacket(r io.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	tag := hdr[0]
	length := int(hdr[1])
	if length&0x80 != 0 {
		numOctets := length & 0x7f
		if numOctets == 0 || numOctets > 4 {
			return 0, nil, errors.New("ldap: unsupported BER length encoding")
		}
		lb := make([]byte, numOctets)
		if _, err := io.ReadFull(r, lb); err != nil {
			return 0, nil, err
		}
		length = decodeInt(lb)
	}
	if length < 0 || length > maxBERPacketBytes {
		return 0, nil, errors.New("ldap: packet too large")
	}
	if length == 0 {
		return tag, []byte{}, nil
	}
	// LimitReader prevents ReadAllMax from reading length+1 bytes and blocking on live LDAP sockets;
	// ReadAllMax still avoids preallocating length bytes when a peer truncates early.
	payload, err := iox.ReadAllMax(io.LimitReader(r, int64(length)), int64(length))
	if err != nil {
		return 0, nil, err
	}
	if len(payload) != length {
		return 0, nil, io.ErrUnexpectedEOF
	}
	return tag, payload, nil
}
