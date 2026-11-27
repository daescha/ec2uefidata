# ec2uefidata

Go encoder and decoder for the AWS EC2 UEFI variable store, the blob that
`aws ec2 register-image --uefi-data` takes. It lets a Go program enroll Secure Boot
keys (PK, KEK, db) into an AMI without the Python `ec2uefidata` tool.

```go
owner := ec2uefidata.GUIDGlobal
blob, err := ec2uefidata.Marshal([]ec2uefidata.Var{
	{Name: "PK", GUID: ec2uefidata.GUIDGlobal, Data: ec2uefidata.SignatureList(owner, pkDER)},
	{Name: "KEK", GUID: ec2uefidata.GUIDGlobal, Data: ec2uefidata.SignatureList(owner, kekDER)},
	{Name: "db", GUID: ec2uefidata.GUIDSecurity, Data: ec2uefidata.SignatureList(owner, dbDER)},
})
// pass blob as UefiData to ec2.RegisterImage
```

- `Marshal` writes the `AMZNUEFI` v0 format: zlib with the AWS dictionary, a CRC32C
  checksum and base64.
- `Unmarshal` reads it back, e.g. from `aws ec2 get-instance-uefi-data`, and
  rejects bad magic, checksums and truncated stores.
- `SignatureList` builds an `EFI_SIGNATURE_LIST` of X.509 certificates.
- No dependencies outside the standard library. A fuzz test checks the round trip.

The format follows [awslabs/python-ec2uefidata](https://github.com/awslabs/python-ec2uefidata);
see [NOTICE](NOTICE).

## License

MIT
