// Command measure prints the sizes of classical and post-quantum keys,
// signatures, JWTs and TLS handshakes, using only the Go standard library.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

var b64 = base64.RawURLEncoding

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// signer is one signature algorithm as a JWT would use it.
type signer struct {
	alg  string
	key  crypto.Signer
	sign func(msg []byte) []byte
	ok   func(msg, sig []byte) bool
	pub  []byte // raw public key bytes as carried in a JWK
}

func signers() []signer {
	rk := must(rsa.GenerateKey(rand.Reader, 2048))
	ek := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	edPub, edk := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		return p, k
	}()
	out := []signer{
		{
			alg: "RS256", key: rk,
			sign: func(m []byte) []byte {
				h := sha256.Sum256(m)
				return must(rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, h[:]))
			},
			ok: func(m, s []byte) bool {
				h := sha256.Sum256(m)
				return rsa.VerifyPKCS1v15(&rk.PublicKey, crypto.SHA256, h[:], s) == nil
			},
			pub: rk.PublicKey.N.Bytes(),
		},
		{
			alg: "ES256", key: ek,
			sign: func(m []byte) []byte {
				h := sha256.Sum256(m)
				r, s := must2(ecdsa.Sign(rand.Reader, ek, h[:]))
				sig := make([]byte, 64)
				r.FillBytes(sig[:32])
				s.FillBytes(sig[32:])
				return sig
			},
			ok: func(m, sig []byte) bool {
				h := sha256.Sum256(m)
				return ecdsa.Verify(&ek.PublicKey, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
			},
			pub: must(ek.PublicKey.Bytes())[1:],
		},
		{
			alg: "EdDSA", key: edk,
			sign: func(m []byte) []byte { return ed25519.Sign(edk, m) },
			ok:   func(m, s []byte) bool { return ed25519.Verify(edPub, m, s) },
			pub:  edPub,
		},
	}
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		k := must(mldsa.GenerateKey(p))
		out = append(out, signer{
			alg: p.String(), key: k,
			sign: func(m []byte) []byte { return must(k.Sign(rand.Reader, m, &mldsa.Options{})) },
			ok:   func(m, s []byte) bool { return mldsa.Verify(k.PublicKey(), m, s, &mldsa.Options{}) == nil },
			pub:  k.PublicKey().Bytes(),
		})
	}
	return out
}

func must2(r, s *big.Int, err error) (*big.Int, *big.Int) {
	if err != nil {
		panic(err)
	}
	return r, s
}

func b64len(n int) int { return base64.StdEncoding.EncodedLen(n) }

func rawSizes(ss []signer) {
	fmt.Println("## Signatures: raw sizes in bytes (base64 length in brackets)")
	fmt.Printf("%-10s %18s %18s %12s\n", "alg", "public key", "signature", "SPKI PEM")
	msg := []byte("x")
	for _, s := range ss {
		sig := s.sign(msg)
		der := must(x509.MarshalPKIXPublicKey(s.key.Public()))
		p := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		fmt.Printf("%-10s %9d (%6d) %9d (%6d) %12d\n", s.alg, len(s.pub), b64len(len(s.pub)), len(sig), b64len(len(sig)), len(p))
	}
	fmt.Println()
	fmt.Println("## Key exchange: bytes each side sends")
	dk := must(mlkem.GenerateKey768())
	ek := dk.EncapsulationKey()
	_, ct := ek.Encapsulate()
	dk2 := must(mlkem.GenerateKey1024())
	ek2 := dk2.EncapsulationKey()
	_, ct2 := ek2.Encapsulate()
	fmt.Printf("%-16s %14s %14s\n", "scheme", "client share", "server share")
	fmt.Printf("%-16s %14d %14d\n", "X25519", 32, 32)
	fmt.Printf("%-16s %14d %14d\n", "P-256 ECDH", 65, 65)
	fmt.Printf("%-16s %14d %14d\n", "ML-KEM-768", len(ek.Bytes()), len(ct))
	fmt.Printf("%-16s %14d %14d\n", "ML-KEM-1024", len(ek2.Bytes()), len(ct2))
	fmt.Printf("%-16s %14d %14d\n", "X25519MLKEM768", len(ek.Bytes())+32, len(ct)+32)
	fmt.Println()
}

// The claims of a typical OIDC ID token with a few roles.
var claims = map[string]any{
	"iss":   "https://login.example.com/",
	"sub":   "auth0|64f1c2a9b7e4d1002a8c9f31",
	"aud":   "https://api.example.com",
	"iat":   1796688000,
	"exp":   1796691600,
	"email": "jordan.rivera@example.com",
	"name":  "Jordan Rivera",
	"scope": "openid profile email orders:read orders:write",
	"roles": []string{"customer", "beta-tester"},
	"sid":   "c0a8e2f4-5d1b-4e7a-9b3c-2f6d8a1e0b47",
}

func makeJWT(s signer) string { return makeJWTWith(s, claims) }

func makeJWTWith(s signer, claims map[string]any) string {
	h := must(json.Marshal(map[string]string{"alg": s.alg, "typ": "JWT", "kid": "2026-12-key-1"}))
	c := must(json.Marshal(claims))
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sig := s.sign([]byte(in))
	if !s.ok([]byte(in), sig) {
		panic("signature did not verify: " + s.alg)
	}
	return in + "." + b64.EncodeToString(sig)
}

func jwtSizes(ss []signer) {
	c := must(json.Marshal(claims))
	fmt.Printf("## JWTs: same header and claims (claims JSON = %d bytes), each one signed and verified\n", len(c))
	fmt.Printf("%-10s %10s %14s %16s %12s\n", "alg", "JWT bytes", "as a cookie", "Bearer header", "JWK bytes")
	dir := *jwtDir
	for _, s := range ss {
		t := makeJWT(s)
		cookie := len("session=") + len(t)
		hdr := len("Authorization: Bearer ") + len(t)
		jwk := len(must(json.Marshal(map[string]string{"kty": "AKP", "alg": s.alg, "kid": "2026-12-key-1", "use": "sig", "pub": b64.EncodeToString(s.pub)})))
		fmt.Printf("%-10s %10d %14d %16d %12d\n", s.alg, len(t), cookie, hdr, jwk)
		if dir != "" {
			must(0, os.WriteFile(filepath.Join(dir, s.alg+".jwt"), []byte(t), 0o600))
		}
	}
	fmt.Println()
}

const cookieLimit = 4096 // bytes of name plus value that Chromium keeps

// padded returns the test claims with a "groups" claim that makes the claims JSON n bytes longer (12 at least).
func padded(n int) map[string]any {
	c := map[string]any{}
	for k, v := range claims {
		c[k] = v
	}
	if n > 0 {
		over := len(`,"groups":""`)
		if n < over {
			n = over
		}
		c["groups"] = strings.Repeat("g", n-over)
	}
	return c
}

// boundary finds, for a cookie named "session", the largest claims JSON whose token still fits
// the cookie limit and the next size up, and returns both tokens.
func boundary(s signer) (fit, over string, fitClaims, overClaims int, ok bool) {
	size := func(n int) (string, int, int) {
		c := padded(n)
		t := makeJWTWith(s, c)
		return t, len(must(json.Marshal(c))), len("session") + len(t)
	}
	if len("session")+len(makeJWTWith(s, map[string]any{})) > cookieLimit {
		return "", "", 0, 0, false
	}
	if _, _, cookie := size(0); cookie > cookieLimit {
		panic("the test claims alone exceed the cookie limit: " + s.alg)
	}
	lo, hi := 12, cookieLimit
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if _, _, cookie := size(mid); cookie <= cookieLimit {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	fit, fitClaims, _ = size(lo)
	over, overClaims, _ = size(lo + 1)
	return fit, over, fitClaims, overClaims, true
}

func boundaries(ss []signer) {
	fmt.Printf("## Largest claims that fit a %d-byte cookie named \"session\" (name plus value)\n", cookieLimit)
	fmt.Printf("%-10s %16s %14s %16s %14s\n", "alg", "claims that fit", "cookie bytes", "one step over", "cookie bytes")
	dir := *boundaryDir
	write := func(name, tok string) {
		if dir != "" {
			must(0, os.WriteFile(filepath.Join(dir, name+".jwt"), []byte(tok), 0o600))
		}
	}
	for _, s := range ss {
		fit, over, fc, oc, ok := boundary(s)
		if !ok {
			empty := makeJWTWith(s, map[string]any{})
			fmt.Printf("%-10s %16s %14s %16s %14d  (token with empty claims)\n", s.alg, "none", "-", "{}", len("session")+len(empty))
			write(s.alg+"-empty", empty)
			continue
		}
		fmt.Printf("%-10s %16d %14d %16d %14d\n", s.alg, fc, len("session")+len(fit), oc, len("session")+len(over))
		write(s.alg+"-fit", fit)
		write(s.alg+"-over", over)
	}
	fmt.Println()
}

func bench(ss []signer) {
	fmt.Printf("## Speed on this machine (%s, %d CPUs, %s): one core, 32-byte message\n", runtime.GOARCH, runtime.NumCPU(), runtime.Version())
	fmt.Println("median of 7 rounds of 200 operations after a warmup round; fastest and slowest round in brackets")
	fmt.Printf("%-10s %30s %30s\n", "alg", "sign", "verify")
	msg := make([]byte, 32)
	const rounds, n = 7, 200
	timeIt := func(f func()) (med, lo, hi time.Duration) {
		for range n {
			f()
		}
		var ds []time.Duration
		for range rounds {
			t0 := time.Now()
			for range n {
				f()
			}
			ds = append(ds, time.Since(t0)/n)
		}
		slices.Sort(ds)
		return ds[rounds/2], ds[0], ds[rounds-1]
	}
	us := func(m, lo, hi time.Duration) string {
		return fmt.Sprintf("%5d µs (%d to %d)", m.Microseconds(), lo.Microseconds(), hi.Microseconds())
	}
	for _, s := range ss {
		sig := s.sign(msg)
		sm, sl, sh := timeIt(func() { sig = s.sign(msg) })
		vm, vl, vh := timeIt(func() { s.ok(msg, sig) })
		fmt.Printf("%-10s %30s %30s\n", s.alg, us(sm, sl, sh), us(vm, vl, vh))
	}
	fmt.Println()
}

// chain builds root -> intermediate -> leaf with one key type and returns
// the server certificate (leaf plus intermediate) and a pool with the root.
func chain(gen func() crypto.Signer) (tls.Certificate, *x509.CertPool) {
	mk := func(cn string, ca bool, pub crypto.PublicKey, parent *x509.Certificate, parentKey crypto.Signer, serial int64) (*x509.Certificate, []byte) {
		t := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn, Organization: []string{"Example Trust Services"}},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  ca,
		}
		if ca {
			t.KeyUsage |= x509.KeyUsageCertSign
		} else {
			t.DNSNames = []string{"api.example.com", "localhost"}
			t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		if parent == nil {
			parent = t
		}
		der := must(x509.CreateCertificate(rand.Reader, t, parent, pub, parentKey))
		return must(x509.ParseCertificate(der)), der
	}
	rootKey, intKey, leafKey := gen(), gen(), gen()
	root, _ := mk("Example Root CA", true, rootKey.Public(), nil, rootKey, 1)
	inter, interDER := mk("Example Issuing CA 1", true, intKey.Public(), root, rootKey, 2)
	_, leafDER := mk("api.example.com", false, leafKey.Public(), inter, intKey, 3)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return tls.Certificate{Certificate: [][]byte{leafDER, interDER}, PrivateKey: leafKey}, pool
}

type countConn struct {
	net.Conn
	wrote, read *atomic.Int64
	first       *atomic.Int64
}

func (c countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.first.CompareAndSwap(0, int64(n))
	c.wrote.Add(int64(n))
	return n, err
}

func (c countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

func handshake(cert tls.Certificate, pool *x509.CertPool, curves []tls.CurveID) (hello, up, down int64, avg time.Duration, group tls.CurveID) {
	ln := must(net.Listen("tcp", "127.0.0.1:0"))
	defer ln.Close()
	scfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := tls.Server(c, scfg)
				if tc.Handshake() == nil {
					buf := make([]byte, 1)
					tc.Read(buf)
				}
			}()
		}
	}()
	const n = 101
	var times []time.Duration
	for i := range n {
		var w, r, f atomic.Int64
		raw := must(net.Dial("tcp", ln.Addr().String()))
		cc := tls.Client(countConn{raw, &w, &r, &f}, &tls.Config{RootCAs: pool, ServerName: "api.example.com", CurvePreferences: curves, MinVersion: tls.VersionTLS13})
		t0 := time.Now()
		if err := cc.Handshake(); err != nil {
			panic(err)
		}
		times = append(times, time.Since(t0))
		if i == n-1 {
			hello, up, down = f.Load(), w.Load(), r.Load()
			group = cc.ConnectionState().CurveID
		}
		cc.Close()
	}
	slices.Sort(times)
	return hello, up, down, times[n/2], group
}

func tlsSizes() {
	fmt.Println("## TLS 1.3 handshake over loopback: leaf + intermediate sent, root trusted, no SCTs or OCSP")
	fmt.Println("ClientHello = the first TLS record the client writes, 5-byte record header included; time = median of 101 handshakes")
	fmt.Printf("%-12s %-22s %12s %12s %12s %12s %10s\n", "cert keys", "client offers", "ClientHello", "client sent", "server sent", "cert chain", "time")
	certs := []struct {
		name string
		gen  func() crypto.Signer
	}{
		{"ECDSA P-256", func() crypto.Signer { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) }},
		{"RSA-2048", func() crypto.Signer { return must(rsa.GenerateKey(rand.Reader, 2048)) }},
		{"ML-DSA-44", func() crypto.Signer { return must(mldsa.GenerateKey(mldsa.MLDSA44())) }},
		{"ML-DSA-65", func() crypto.Signer { return must(mldsa.GenerateKey(mldsa.MLDSA65())) }},
	}
	kx := []struct {
		name   string
		curves []tls.CurveID
	}{
		{"X25519 only", []tls.CurveID{tls.X25519}},
		{"X25519MLKEM768 only", []tls.CurveID{tls.X25519MLKEM768}},
		{"Go default list", nil},
	}
	for _, c := range certs {
		cert, pool := chain(c.gen)
		chainBytes := len(cert.Certificate[0]) + len(cert.Certificate[1])
		for _, k := range kx {
			hello, up, down, med, group := handshake(cert, pool, k.curves)
			if k.curves != nil && group != k.curves[0] {
				panic("unexpected group")
			}
			if k.curves == nil && group != tls.X25519MLKEM768 {
				panic("default did not negotiate X25519MLKEM768")
			}
			fmt.Printf("%-12s %-22s %12d %12d %12d %12d %10s\n", c.name, k.name, hello, up, down, chainBytes, med.Round(10*time.Microsecond))
		}
	}
	fmt.Println()
}

var (
	jwtDir      = flag.String("jwt-dir", "", "also write each signed JWT to this directory as <alg>.jwt")
	boundaryDir = flag.String("boundary-dir", "", "also write the largest fitting and first oversized JWT per algorithm to this directory")
)

func main() {
	flag.Parse()
	ss := signers()
	rawSizes(ss)
	jwtSizes(ss)
	boundaries(ss)
	bench(ss)
	tlsSizes()
}
