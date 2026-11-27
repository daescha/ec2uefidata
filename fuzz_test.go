package ec2uefidata_test

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
	"reflect"
	"testing"

	"github.com/daescha/ec2uefidata"
)

func FuzzUnmarshal(f *testing.F) {
	dict, err := os.ReadFile("uefi_v0_dict.bin")
	if err != nil {
		f.Fatal(err)
	}
	for _, vars := range [][]ec2uefidata.Var{store(), nil, {{Name: "x"}}} {
		blob, err := ec2uefidata.Marshal(vars)
		if err != nil {
			f.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(blob)
		r, err := zlib.NewReaderDict(bytes.NewReader(raw[16:]), dict)
		if err != nil {
			f.Fatal(err)
		}
		payload, err := io.ReadAll(r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(payload)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		var z bytes.Buffer
		w, _ := zlib.NewWriterLevelDict(&z, zlib.BestSpeed, dict)
		_, _ = w.Write(payload)
		_ = w.Close()
		hdr := binary.LittleEndian.AppendUint64(nil, 0x494645554e5a4d41)
		hdr = binary.LittleEndian.AppendUint32(hdr, crc32.Update(0, crc32.MakeTable(crc32.Castagnoli), append(make([]byte, 4), z.Bytes()...)))
		hdr = binary.LittleEndian.AppendUint32(hdr, 0)
		vars, err := ec2uefidata.Unmarshal(base64.StdEncoding.EncodeToString(append(hdr, z.Bytes()...)))
		if err != nil {
			return
		}
		blob, err := ec2uefidata.Marshal(vars)
		if err != nil {
			t.Fatalf("Marshal(%+v): %v", vars, err)
		}
		got, err := ec2uefidata.Unmarshal(blob)
		if err != nil {
			t.Fatalf("Unmarshal(Marshal(%+v)): %v", vars, err)
		}
		if !reflect.DeepEqual(got, vars) {
			t.Fatalf("round-trip: got %+v, want %+v", got, vars)
		}
	})
}
