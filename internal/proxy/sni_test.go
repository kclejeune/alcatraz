package proxy

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// buildFragmentedPQClientHello constructs a synthetic ClientHello with a large PQ-sized key_share
// extension (~1.4 KiB) split across multiple TLS handshake records.
func buildFragmentedPQClientHello(sni string, chunkSize int) []byte {
	var exts bytes.Buffer
	// Large fake PQ key_share extension (type 0x0033, 1400 bytes) before SNI.
	pqPayload := make([]byte, 1400)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(pqPayload)))
	exts.Write(pqPayload)

	// SNI extension (type 0x0000) placed after the large PQ key share.
	var sniExt bytes.Buffer
	listLen := 1 + 2 + len(sni)
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(listLen))
	sniExt.WriteByte(0x00) // host_name
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sni)))
	sniExt.WriteString(sni)

	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sniExt.Len()))
	exts.Write(sniExt.Bytes())

	var ch bytes.Buffer
	ch.Write([]byte{0x03, 0x03}) // legacy_version TLS 1.2
	ch.Write(make([]byte, 32))   // random
	ch.WriteByte(0)              // session_id len
	ch.Write([]byte{0x00, 0x02, 0x13, 0x01})
	ch.Write([]byte{0x01, 0x00}) // compression_methods
	_ = binary.Write(&ch, binary.BigEndian, uint16(exts.Len()))
	ch.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	hsLen := ch.Len()
	hs.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	hs.Write(ch.Bytes())

	// Fragment handshake bytes across multiple TLS handshake records.
	var wire bytes.Buffer
	msg := hs.Bytes()
	for len(msg) > 0 {
		n := min(chunkSize, len(msg))
		wire.Write([]byte{0x16, 0x03, 0x01, byte(n >> 8), byte(n)})
		wire.Write(msg[:n])
		msg = msg[n:]
	}
	return wire.Bytes()
}

func TestReadClientHelloSNI_MultiRecordPQ(t *testing.T) {
	wire := buildFragmentedPQClientHello("pq-app.example.com", 512)
	sni, peeked, err := readClientHelloSNI(bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("readClientHelloSNI multi-record PQ: %v", err)
	}
	if sni != "pq-app.example.com" {
		t.Fatalf("got SNI %q, want pq-app.example.com", sni)
	}
	if !bytes.Equal(peeked, wire) {
		t.Fatalf("peeked bytes (%d) do not match original wire bytes (%d)", len(peeked), len(wire))
	}
}
