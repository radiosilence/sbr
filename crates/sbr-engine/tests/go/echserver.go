// Command echserver is a TLS 1.3 server with Encrypted Client Hello from
// Go's crypto/tls, for the interop tests in ../ech.rs. It answers each
// connection's first request with what it saw: whether it accepted ECH, the
// server name, and the key exchange group.
//
// It prints, one per line: addr=, ca= (base64 DER of the CA behind its
// certificate for inner.test and public.test), ech= (the
// ECHConfigList it decrypts with, base64) and stale= (a list for a key it
// does not hold). With -hrr it takes only P-384, so every client gets a
// HelloRetryRequest.
package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"math/big"
	"time"
)

func echConfig(id uint8, pub []byte) []byte {
	c := []byte{id, 0x00, 0x20}
	c = binary.BigEndian.AppendUint16(c, uint16(len(pub)))
	c = append(c, pub...)
	// HKDF-SHA256 with AES-128-GCM, and with ChaCha20-Poly1305.
	c = append(c, 0, 8, 0, 1, 0, 1, 0, 1, 0, 3)
	c = append(c, 0) // maximum_name_length
	c = append(c, byte(len("public.test")))
	c = append(c, "public.test"...)
	c = append(c, 0, 0) // extensions
	out := []byte{0xfe, 0x0d}
	out = binary.BigEndian.AppendUint16(out, uint16(len(c)))
	return append(out, c...)
}

func list(config []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func main() {
	hrr := flag.Bool("hrr", false, "accept only P-384")
	flag.Parse()

	caKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "echserver CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDer := must(x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey))
	ca := must(x509.ParseCertificate(caDer))
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"inner.test", "public.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der := must(x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey))

	current := must(ecdh.X25519().GenerateKey(rand.Reader))
	stale := must(ecdh.X25519().GenerateKey(rand.Reader))
	currentConfig := echConfig(1, current.PublicKey().Bytes())

	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			Config:      currentConfig,
			PrivateKey:  current.Bytes(),
			SendAsRetry: true,
		}},
	}
	if *hrr {
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP384}
	}
	ln := must(tls.Listen("tcp", "127.0.0.1:0", cfg))
	b64 := base64.StdEncoding.EncodeToString
	fmt.Printf("addr=%s\nca=%s\nech=%s\nstale=%s\n", ln.Addr(), b64(caDer), b64(list(currentConfig)),
		b64(list(echConfig(2, stale.PublicKey().Bytes()))))

	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go serve(c.(*tls.Conn))
	}
}

func serve(c *tls.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if c.Handshake() != nil {
		return
	}
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	st := c.ConnectionState()
	fmt.Fprintf(c, "HTTP/1.0 200 ok\r\n\r\nech=%v sni=%s group=%d\n", st.ECHAccepted, st.ServerName, st.CurveID)
}
