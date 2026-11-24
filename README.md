# uefivars

Go encoder and decoder for the AWS EC2 UEFI variable store, the blob that
`aws ec2 register-image --uefi-data` takes. It lets a Go program enroll Secure Boot
keys (PK, KEK, db) into an AMI without the Python `uefivars` tool.

```go
owner := uefivars.GUIDGlobal
blob, err := uefivars.Marshal([]uefivars.Var{
	{Name: "PK", GUID: uefivars.GUIDGlobal, Data: uefivars.SignatureList(owner, pkDER)},
	{Name: "KEK", GUID: uefivars.GUIDGlobal, Data: uefivars.SignatureList(owner, kekDER)},
	{Name: "db", GUID: uefivars.GUIDSecurity, Data: uefivars.SignatureList(owner, dbDER)},
})
// pass blob as UefiData to ec2.RegisterImage
```

- `Marshal` writes the `AMZNUEFI` v0 format: zlib with the AWS dictionary, a CRC32C
  checksum and base64.
- `Unmarshal` reads it back, e.g. from `aws ec2 get-instance-uefi-data`, and
  rejects bad magic, checksums and truncated stores.
- `SignatureList` builds an `EFI_SIGNATURE_LIST` of X.509 certificates.
- No dependencies outside the standard library. A fuzz test checks the round trip.

The format follows [awslabs/python-uefivars](https://github.com/awslabs/python-uefivars);
see [NOTICE](NOTICE).

## License

MIT
