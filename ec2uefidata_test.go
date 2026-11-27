package ec2uefidata_test

import (
	"encoding/base64"
	"encoding/binary"
	"reflect"
	"strings"
	"testing"

	"github.com/daescha/ec2uefidata"
)

var (
	pkDER  = []byte{0x30, 0x82, 0x01, 0x0a, 0xde, 0xad, 0xbe, 0xef}
	kekDER = []byte{0x30, 0x82, 0x02, 0x0b, 0xca, 0xfe}
	dbDER  = []byte{0x30, 0x82, 0x03, 0x0c, 0x01, 0x02, 0x03, 0x04, 0x05}
)

func store() []ec2uefidata.Var {
	owner := ec2uefidata.GUIDGlobal
	return []ec2uefidata.Var{
		{Name: "PK", GUID: ec2uefidata.GUIDGlobal, Data: ec2uefidata.SignatureList(owner, pkDER)},
		{Name: "KEK", GUID: ec2uefidata.GUIDGlobal, Data: ec2uefidata.SignatureList(owner, kekDER)},
		{Name: "db", GUID: ec2uefidata.GUIDSecurity, Data: ec2uefidata.SignatureList(owner, dbDER)},
	}
}

func marshal(t *testing.T) []byte {
	t.Helper()
	blob, err := ec2uefidata.Marshal(store())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSignatureList(t *testing.T) {
	esl := ec2uefidata.SignatureList(ec2uefidata.GUIDGlobal, dbDER)
	if len(esl) != 16+12+16+len(dbDER) {
		t.Fatalf("len %d", len(esl))
	}
	x509 := []byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}
	if !reflect.DeepEqual(esl[:16], x509) {
		t.Errorf("type GUID %x", esl[:16])
	}
	if got := binary.LittleEndian.Uint32(esl[16:20]); got != uint32(len(esl)) {
		t.Errorf("list size %d", got)
	}
	if got := binary.LittleEndian.Uint32(esl[20:24]); got != 0 {
		t.Errorf("header size %d", got)
	}
	if got := binary.LittleEndian.Uint32(esl[24:28]); got != uint32(16+len(dbDER)) {
		t.Errorf("signature size %d", got)
	}
	if !reflect.DeepEqual(esl[44:], dbDER) {
		t.Errorf("DER %x", esl[44:])
	}
	if two := ec2uefidata.SignatureList(ec2uefidata.GUIDGlobal, dbDER, dbDER); len(two) != 2*len(esl) {
		t.Errorf("two certificates: len %d", len(two))
	}
}

func TestRoundTrip(t *testing.T) {
	got, err := ec2uefidata.Unmarshal(base64.StdEncoding.EncodeToString(marshal(t)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, store()) {
		t.Fatalf("got %+v", got)
	}
}

func TestHeader(t *testing.T) {
	raw := marshal(t)
	if got := binary.LittleEndian.Uint64(raw[:8]); got != 0x494645554e5a4d41 {
		t.Errorf("magic %#x", got)
	}
	if got := binary.LittleEndian.Uint32(raw[12:16]); got != 0 {
		t.Errorf("version %d", got)
	}
}

func TestUnmarshalRejects(t *testing.T) {
	corrupt := marshal(t)
	corrupt[len(corrupt)-1] ^= 0xff
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"corrupted":   {corrupt, "checksum mismatch"},
		"not a store": {make([]byte, 32), "bad magic"},
		"truncated":   {make([]byte, 8), "truncated"},
	} {
		_, err := ec2uefidata.Unmarshal(base64.StdEncoding.EncodeToString(tc.raw))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want %q", name, err, tc.want)
		}
	}
}
