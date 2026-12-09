package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"strings"
	"testing"
)

// Sizes fixed by FIPS 204, FIPS 186-5 and RFC 8017, in bytes.
var wantSizes = map[string]struct{ pub, sig int }{
	"RS256":     {256, 256},
	"ES256":     {64, 64},
	"EdDSA":     {32, 64},
	"ML-DSA-44": {1312, 2420},
	"ML-DSA-65": {1952, 3309},
	"ML-DSA-87": {2592, 4627},
}

func TestSignersMatchStandardSizes(t *testing.T) {
	ss := signers()
	if len(ss) != len(wantSizes) {
		t.Fatalf("got %d signers, want %d", len(ss), len(wantSizes))
	}
	msg := []byte("message")
	for _, s := range ss {
		want, ok := wantSizes[s.alg]
		if !ok {
			t.Fatalf("unexpected algorithm %q", s.alg)
		}
		sig := s.sign(msg)
		if len(s.pub) != want.pub || len(sig) != want.sig {
			t.Errorf("%s: public key %d B, signature %d B; want %d and %d", s.alg, len(s.pub), len(sig), want.pub, want.sig)
		}
		if !s.ok(msg, sig) {
			t.Errorf("%s: signature did not verify", s.alg)
		}
		if s.ok([]byte("another message"), sig) {
			t.Errorf("%s: signature verified for a different message", s.alg)
		}
	}
}

func TestJWTShapeAndSize(t *testing.T) {
	for _, s := range signers() {
		tok := makeJWT(s)
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			t.Fatalf("%s: %d parts, want 3", s.alg, len(parts))
		}
		if strings.ContainsAny(tok, "=+/") {
			t.Errorf("%s: token is not unpadded base64url", s.alg)
		}
		sig, err := b64.DecodeString(parts[2])
		if err != nil {
			t.Fatalf("%s: %v", s.alg, err)
		}
		if len(sig) != wantSizes[s.alg].sig {
			t.Errorf("%s: JWT signature is %d B, want %d", s.alg, len(sig), wantSizes[s.alg].sig)
		}
		if !s.ok([]byte(parts[0]+"."+parts[1]), sig) {
			t.Errorf("%s: JWT signature did not verify", s.alg)
		}
	}
}

func TestHandshakeNegotiatesRequestedGroup(t *testing.T) {
	gens := map[string]func() crypto.Signer{
		"ECDSA P-256": func() crypto.Signer { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) },
		"ML-DSA-44":   func() crypto.Signer { return must(mldsa.GenerateKey(mldsa.MLDSA44())) },
	}
	for name, gen := range gens {
		cert, pool := chain(gen)
		classic, _, _, _, g1 := handshake(cert, pool, []tls.CurveID{tls.X25519})
		hybrid, _, down, _, g2 := handshake(cert, pool, []tls.CurveID{tls.X25519MLKEM768})
		if g1 != tls.X25519 || g2 != tls.X25519MLKEM768 {
			t.Fatalf("%s: negotiated %v and %v", name, g1, g2)
		}
		// The hybrid key share adds the 1184-byte ML-KEM-768 encapsulation key.
		if hybrid-classic != 1184 {
			t.Errorf("%s: ClientHello grew by %d B, want 1184", name, hybrid-classic)
		}
		if chainLen := int64(len(cert.Certificate[0]) + len(cert.Certificate[1])); down <= chainLen {
			t.Errorf("%s: server sent %d B, less than its %d B chain", name, down, chainLen)
		}
	}
}

func TestBoundary(t *testing.T) {
	for _, s := range signers() {
		fit, over, fc, oc, ok := boundary(s)
		if s.alg == "ML-DSA-65" || s.alg == "ML-DSA-87" {
			if ok {
				t.Errorf("%s: a token fits the cookie limit, want none", s.alg)
			}
			continue
		}
		if !ok {
			t.Fatalf("%s: no token fits the cookie limit", s.alg)
		}
		if n := len("session") + len(fit); n > cookieLimit {
			t.Errorf("%s: fitting cookie is %d bytes", s.alg, n)
		}
		if n := len("session") + len(over); n <= cookieLimit {
			t.Errorf("%s: oversized cookie is %d bytes", s.alg, n)
		}
		if oc != fc+1 {
			t.Errorf("%s: claims sizes %d and %d are not one byte apart", s.alg, fc, oc)
		}
	}
}
