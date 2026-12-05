// Package ec2uefidata encodes and decodes the AWS EC2 UEFI variable store used by register-image --uefi-data.
package ec2uefidata

import (
	"bytes"
	"compress/zlib"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
)

//go:embed uefi_v0_dict.bin
var v0Dict []byte

const (
	awsMagic     = 0x494645554e5a4d41
	awsVersion   = 0
	attrDefault  = 0x27
	guidLen      = 16
	timestampLen = 16
	digestLen    = 32
)

var (
	// GUIDGlobal is the EFI global variable vendor GUID, owner of PK and KEK.
	GUIDGlobal = [guidLen]byte{0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}
	// GUIDSecurity is the EFI image security database GUID, owner of db and dbx.
	GUIDSecurity = [guidLen]byte{0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f}
	guidCertX509 = [guidLen]byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}

	castagnoli = crc32.MakeTable(crc32.Castagnoli)
)

// Var is one UEFI variable; Marshal sets the attributes to NV, BS, RT and time-based authenticated write.
type Var struct {
	// Name is the variable name, such as PK or db, stored as its raw string bytes.
	Name string
	GUID [guidLen]byte
	// Data is the variable value, such as the output of SignatureList.
	Data []byte
}

// SignatureList returns an EFI_SIGNATURE_LIST per DER certificate in ders, each with owner as its signature owner.
func SignatureList(owner [guidLen]byte, ders ...[]byte) []byte {
	var out bytes.Buffer
	for _, der := range ders {
		sigSize := guidLen + len(der)
		out.Write(guidCertX509[:])
		_ = binary.Write(&out, binary.LittleEndian, uint32(guidLen+3*4+sigSize)) //nolint:gosec // certificate DER sizes fit in uint32
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		_ = binary.Write(&out, binary.LittleEndian, uint32(sigSize)) //nolint:gosec // certificate DER sizes fit in uint32
		out.Write(owner[:])
		out.Write(der)
	}
	return out.Bytes()
}

func writeData(buf *bytes.Buffer, data []byte) {
	_ = binary.Write(buf, binary.LittleEndian, uint64(len(data)))
	buf.Write(data)
}

// Marshal encodes vars as the base64 variable store blob that register-image --uefi-data accepts.
func Marshal(vars []Var) (string, error) {
	var raw bytes.Buffer
	_ = binary.Write(&raw, binary.LittleEndian, uint64(len(vars)))
	for _, v := range vars {
		writeData(&raw, []byte(v.Name))
		writeData(&raw, v.Data)
		raw.Write(v.GUID[:])
		_ = binary.Write(&raw, binary.LittleEndian, uint32(attrDefault))
		raw.Write(make([]byte, timestampLen))
		writeData(&raw, make([]byte, digestLen))
	}

	var z bytes.Buffer
	w, err := zlib.NewWriterLevelDict(&z, zlib.BestCompression, v0Dict)
	if err != nil {
		return "", fmt.Errorf("creating zlib writer: %w", err)
	}
	if _, err = w.Write(raw.Bytes()); err != nil {
		return "", fmt.Errorf("compressing variable store: %w", err)
	}
	if err = w.Close(); err != nil {
		return "", fmt.Errorf("flushing variable store: %w", err)
	}

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint64(awsMagic))
	_ = binary.Write(&out, binary.LittleEndian, crc32.Update(0, castagnoli, append(make([]byte, 4), z.Bytes()...)))
	_ = binary.Write(&out, binary.LittleEndian, uint32(awsVersion))
	out.Write(z.Bytes())
	return base64.StdEncoding.EncodeToString(out.Bytes()), nil
}

// Unmarshal decodes a base64 variable store blob and checks its magic, CRC32C checksum and version.
func Unmarshal(blob string) ([]Var, error) {
	buf, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return nil, fmt.Errorf("decoding base64: %w", err)
	}
	if len(buf) < 16 {
		return nil, fmt.Errorf("variable store truncated: %d bytes", len(buf))
	}
	if magic := binary.LittleEndian.Uint64(buf[:8]); magic != awsMagic {
		return nil, fmt.Errorf("bad magic: %#x", magic)
	}
	want := binary.LittleEndian.Uint32(buf[8:12])
	if got := crc32.Update(0, castagnoli, append(make([]byte, 4), buf[16:]...)); got != want {
		return nil, fmt.Errorf("checksum mismatch: got %#x want %#x", got, want)
	}
	if v := binary.LittleEndian.Uint32(buf[12:16]); v != awsVersion {
		return nil, fmt.Errorf("unsupported variable store version %d", v)
	}
	r, err := zlib.NewReaderDict(bytes.NewReader(buf[16:]), v0Dict)
	if err != nil {
		return nil, fmt.Errorf("creating zlib reader: %w", err)
	}
	defer func() { _ = r.Close() }()
	var raw bytes.Buffer
	if _, err = raw.ReadFrom(r); err != nil {
		return nil, fmt.Errorf("decompressing variable store: %w", err)
	}

	read := func(n int) ([]byte, error) {
		if n < 0 || n > raw.Len() {
			return nil, errors.New("unexpected end of variable store")
		}
		return raw.Next(n), nil
	}
	readData := func() ([]byte, error) {
		n, err := read(8)
		if err != nil {
			return nil, err
		}
		return read(int(binary.LittleEndian.Uint64(n))) //nolint:gosec // read rejects a wrapped negative length
	}
	count, err := read(8)
	if err != nil {
		return nil, err
	}
	vars := make([]Var, 0, min(binary.LittleEndian.Uint64(count), uint64(raw.Len()))) //nolint:gosec // Len is never negative
	for range binary.LittleEndian.Uint64(count) {
		name, err := readData()
		if err != nil {
			return nil, err
		}
		v := Var{Name: string(name)}
		if v.Data, err = readData(); err != nil {
			return nil, err
		}
		v.Data = bytes.Clone(v.Data)
		guid, err := read(guidLen)
		if err != nil {
			return nil, err
		}
		v.GUID = [guidLen]byte(guid)
		attr, err := read(4)
		if err != nil {
			return nil, err
		}
		if binary.LittleEndian.Uint32(attr)&0x20 != 0 {
			if _, err = read(timestampLen); err != nil {
				return nil, err
			}
			if _, err = readData(); err != nil {
				return nil, err
			}
		}
		vars = append(vars, v)
	}
	return vars, nil
}
