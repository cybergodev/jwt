# Test fixtures

Fixed-size RSA private keys (PKCS#8 PEM) loaded by `testRSAKey` in
`asymmetric_test.go`: `rsa-2048.pem`, `rsa-3072.pem`, `rsa-4096.pem`,
`rsa-8192.pem`. They are throwaway fixtures generated with `crypto/rand`
exclusively for this repo's tests — they protect nothing and must never be
reused outside tests.
