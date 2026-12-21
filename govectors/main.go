// Copyright 2026 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Command govectors writes tests/data/go-vectors.json: what Go nkeys, at the version go.mod
// pins, computes for keys, signatures, sealed payloads, parsing edge cases, malformed curve
// peers, and the Ed25519 edge vectors of tests/data/ed25519/.
//
// It is deterministic: every key and nonce comes from a fixed byte stream through Go nkeys'
// *WithRand functions, so running it again writes the same file byte for byte.
//
//	cd govectors && go run . > ../tests/data/go-vectors.json
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/nats-io/nkeys"
	naclbox "golang.org/x/crypto/nacl/box"
)

// stream is a deterministic byte stream: SHA-256 of a label and a block counter.
type stream struct {
	label string
	n     uint64
	buf   []byte
}

func newStream(label string) *stream { return &stream{label: label} }

func (s *stream) Read(p []byte) (int, error) {
	for len(s.buf) < len(p) {
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], s.n)
		s.n++
		h := sha256.Sum256(append([]byte(s.label), c[:]...))
		s.buf = append(s.buf, h[:]...)
	}
	copy(p, s.buf[:len(p)])
	s.buf = s.buf[len(p):]
	return len(p), nil
}

func (s *stream) bytes(n int) []byte {
	b := make([]byte, n)
	_, _ = io.ReadFull(s, b)
	return b
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// decode is Go nkeys' Decode of an Ed25519 or X25519 public key, without the algorithm it
// returns; any other algorithm is a bug in the generator.
func decode(prefix nkeys.PrefixByte, src string) []byte {
	alg, raw, err := nkeys.Decode(prefix, []byte(src))
	if err != nil {
		panic(err)
	}
	if alg != nkeys.AlgEd25519 && alg != nkeys.AlgX25519 {
		panic(fmt.Sprintf("decode: %s is not a classical algorithm", alg))
	}
	return raw
}

func hx(b []byte) string { return hex.EncodeToString(b) }

type Signature struct {
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

type Ed25519Key struct {
	Role       string      `json:"role"`
	Raw        string      `json:"raw"`
	Seed       string      `json:"seed"`
	PublicKey  string      `json:"public_key"`
	PrivateKey string      `json:"private_key"`
	Signatures []Signature `json:"signatures"`
}

type CurveKey struct {
	Raw        string `json:"raw"`
	Seed       string `json:"seed"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

type Seal struct {
	Sender    int    `json:"sender"`
	Recipient int    `json:"recipient"`
	Nonce     string `json:"nonce"`
	Message   string `json:"message"`
	Sealed    string `json:"sealed"`
}

// Result of a Go nkeys call on a parse case: whether it succeeded, and what it gave.
type Result struct {
	OK        bool   `json:"ok"`
	Role      string `json:"role,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	Key       string `json:"key,omitempty"`
}

type Parse struct {
	ID                       string `json:"id"`
	Class                    string `json:"class"`
	Input                    string `json:"input_hex"`
	FromPublicKey            Result `json:"from_public_key"`
	FromSeed                 Result `json:"from_seed"`
	DecodeSeed               Result `json:"decode_seed"`
	IsValidPublicKey         bool   `json:"is_valid_public_key"`
	IsValidPublicUserKey     bool   `json:"is_valid_public_user_key"`
	IsValidPublicAccountKey  bool   `json:"is_valid_public_account_key"`
	IsValidPublicServerKey   bool   `json:"is_valid_public_server_key"`
	IsValidPublicClusterKey  bool   `json:"is_valid_public_cluster_key"`
	IsValidPublicOperatorKey bool   `json:"is_valid_public_operator_key"`
	IsValidPublicCurveKey    bool   `json:"is_valid_public_curve_key"`
}

type Peer struct {
	ID    string `json:"id"`
	Class string `json:"class"`
	Peer  string `json:"peer"`
	Seal  bool   `json:"seal_ok"`
	Open  bool   `json:"open_ok"`
	Valid bool   `json:"is_valid_public_curve_key"`
}

type Verify struct {
	Source      string `json:"source"`
	ID          string `json:"id"`
	Expected    string `json:"expected,omitempty"`
	PublicKey   string `json:"public_key"`
	Encoded     string `json:"encoded"`
	Message     string `json:"message"`
	Signature   string `json:"signature"`
	GoCrypto    bool   `json:"go_crypto_ed25519_verify"`
	GoNkeysKey  bool   `json:"go_nkeys_from_public_key"`
	GoNkeysSigs bool   `json:"go_nkeys_verify"`
}

type Output struct {
	Description string       `json:"description"`
	GoNkeys     string       `json:"go_nkeys"`
	Ed25519     []Ed25519Key `json:"ed25519"`
	Curve       []CurveKey   `json:"curve"`
	Seals       []Seal       `json:"seals"`
	Parse       []Parse      `json:"parse"`
	Peers       []Peer       `json:"peers"`
	Verify      []Verify     `json:"verify"`
}

func messages(s *stream) [][]byte {
	out := [][]byte{{}, []byte("hello nats"), {0}}
	for _, n := range []int{1, 31, 64, 1000} {
		out = append(out, s.bytes(n))
	}
	return out
}

func roleName(p nkeys.PrefixByte) string { return p.String() }

func publicRole(pk string) string {
	if pk == "" {
		return ""
	}
	return roleName(nkeys.Prefix(pk))
}

func parseCase(id, class, input string) Parse {
	p := Parse{ID: id, Class: class, Input: hx([]byte(input))}
	if kp, err := nkeys.FromPublicKey(input); err == nil {
		pk := must(kp.PublicKey())
		raw := decode(nkeys.Prefix(pk), pk)
		p.FromPublicKey = Result{OK: true, Role: publicRole(pk), PublicKey: pk, Key: hx(raw)}
	}
	if kp, err := nkeys.FromSeed([]byte(input)); err == nil {
		pk := must(kp.PublicKey())
		p.FromSeed = Result{OK: true, Role: publicRole(pk), PublicKey: pk}
	}
	if role, _, raw, err := nkeys.DecodeSeed([]byte(input)); err == nil {
		p.DecodeSeed = Result{OK: true, Role: roleName(role), Key: hx(raw)}
	}
	p.IsValidPublicKey = nkeys.IsValidPublicKey(input)
	p.IsValidPublicUserKey = nkeys.IsValidPublicUserKey(input)
	p.IsValidPublicAccountKey = nkeys.IsValidPublicAccountKey(input)
	p.IsValidPublicServerKey = nkeys.IsValidPublicServerKey(input)
	p.IsValidPublicClusterKey = nkeys.IsValidPublicClusterKey(input)
	p.IsValidPublicOperatorKey = nkeys.IsValidPublicOperatorKey(input)
	p.IsValidPublicCurveKey = nkeys.IsValidPublicCurveKey(input)
	return p
}

// crc16 is CRC-16/XMODEM, for building framed inputs with a valid checksum.
func crc16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// frame encodes raw bytes with their CRC as base32 without padding, whatever they are.
func frame(raw []byte) string {
	c := crc16(raw)
	data := append(append([]byte{}, raw...), byte(c), byte(c>>8))
	return strings.TrimRight(base32Std(data), "=")
}

func base32Std(b []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var out strings.Builder
	var buf, bits uint
	for _, c := range b {
		buf = buf<<8 | uint(c)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out.WriteByte(alphabet[buf>>bits&31])
		}
	}
	if bits > 0 {
		out.WriteByte(alphabet[buf<<(5-bits)&31])
	}
	return out.String()
}

func goNkeysVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if d.Path == "github.com/nats-io/nkeys" {
				return d.Version
			}
		}
	}
	return "unknown"
}

func main() {
	o := Output{
		Description: "Go nkeys' results, written by govectors in nats-io/nkeys.rs; see tests/data/README.md. Test-only keys.",
		GoNkeys:     goNkeysVersion(),
	}

	// Ed25519 key pairs of every role, and their signatures.
	msgs := messages(newStream("messages"))
	roles := []nkeys.PrefixByte{nkeys.PrefixByteOperator, nkeys.PrefixByteAccount, nkeys.PrefixByteUser,
		nkeys.PrefixByteServer, nkeys.PrefixByteCluster}
	var edKeys []nkeys.KeyPair
	for _, role := range roles {
		for k := 0; k < 3; k++ {
			s := newStream(fmt.Sprintf("ed25519 %s %d", roleName(role), k))
			raw := s.bytes(32)
			kp := must(nkeys.CreatePairWithRand(role, nkeys.AlgEd25519, bytes.NewReader(raw)))
			v := Ed25519Key{
				Role:       roleName(role),
				Raw:        hx(raw),
				Seed:       string(must(kp.Seed())),
				PublicKey:  must(kp.PublicKey()),
				PrivateKey: string(must(kp.PrivateKey())),
			}
			for _, m := range msgs {
				v.Signatures = append(v.Signatures, Signature{Message: hx(m), Signature: hx(must(kp.Sign(m)))})
			}
			o.Ed25519 = append(o.Ed25519, v)
			edKeys = append(edKeys, kp)
		}
	}

	// Curve key pairs and fixed-nonce sealed payloads between them.
	var curves []nkeys.KeyPair
	for k := 0; k < 6; k++ {
		raw := newStream(fmt.Sprintf("curve %d", k)).bytes(32)
		kp := must(nkeys.CreateCurveKeysWithRand(nkeys.AlgX25519, bytes.NewReader(raw)))
		curves = append(curves, kp)
		o.Curve = append(o.Curve, CurveKey{
			Raw:        hx(raw),
			Seed:       string(must(kp.Seed())),
			PublicKey:  must(kp.PublicKey()),
			PrivateKey: string(must(kp.PrivateKey())),
		})
	}
	nonces := newStream("nonces")
	sealMsgs := messages(newStream("seal messages"))
	for i, m := range sealMsgs {
		s, r := i%len(curves), (i*5+1)%len(curves)
		nonce := nonces.bytes(24)
		rpub := must(curves[r].PublicKey())
		sealed := must(curves[s].SealWithRand(m, rpub, bytes.NewReader(nonce)))
		o.Seals = append(o.Seals, Seal{Sender: s, Recipient: r, Nonce: hx(nonce), Message: hx(m), Sealed: hx(sealed)})
	}

	// Parsing: canonical keys and seeds of every role, and the edge cases, each with its class.
	user := edKeys[6]
	userPub := must(user.PublicKey())
	userSeed := string(must(user.Seed()))
	curvePub := must(curves[0].PublicKey())
	curveSeed := string(must(curves[0].Seed()))
	add := func(id, class, input string) { o.Parse = append(o.Parse, parseCase(id, class, input)) }
	for i, kp := range edKeys {
		add(fmt.Sprintf("canonical/public-%d", i), "canonical", must(kp.PublicKey()))
		add(fmt.Sprintf("canonical/seed-%d", i), "canonical", string(must(kp.Seed())))
	}
	add("canonical/curve-public", "canonical", curvePub)
	add("canonical/curve-seed", "curve-seed", curveSeed)
	for _, c := range []struct{ id, input string }{
		{"lf-end", userPub + "\n"}, {"crlf-end", userPub + "\r\n"}, {"lf-middle", userPub[:20] + "\n" + userPub[20:]},
		{"cr-start", "\r" + userPub}, {"seed-lf-end", userSeed + "\n"}, {"seed-crlf-end", userSeed + "\r\n"},
		{"seed-lf-middle", userSeed[:30] + "\n" + userSeed[30:]},
	} {
		add("crlf/"+c.id, "crlf", c.input)
	}
	for _, tail := range []string{"A", "Q", "AAA", "AAAAAA"} {
		add("dangling/public-"+tail, "dangling", userPub+tail)
	}
	// A seed's last character carries two unused bits.
	last := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", userSeed[57])
	for bit := 1; bit <= 3; bit++ {
		c := "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[last|bit]
		if c != userSeed[57] {
			add(fmt.Sprintf("trailing-bits/seed-%d", bit), "trailing-bits", userSeed[:57]+string(c))
		}
	}
	// Low bits in the seed's role byte and in a public key's prefix byte, CRC recomputed.
	_, _, rawSeed, _ := nkeys.DecodeSeed([]byte(userSeed))
	for _, low := range []byte{1, 4, 7} {
		b1 := byte(nkeys.PrefixByteSeed) | byte(nkeys.PrefixByteUser)>>5
		b2 := (byte(nkeys.PrefixByteUser)&31)<<3 | low
		add(fmt.Sprintf("role-low-bits/%d", low), "role-low-bits", frame(append([]byte{b1, b2}, rawSeed...)))
	}
	userRaw := decode(nkeys.PrefixByteUser, userPub)
	for _, low := range []byte{1, 7} {
		add(fmt.Sprintf("prefix-low-bits/user-%d", low), "prefix-low-bits",
			frame(append([]byte{byte(nkeys.PrefixByteUser) | low}, userRaw...)))
	}
	curveRaw := decode(nkeys.PrefixByteCurve, curvePub)
	add("prefix-low-bits/curve-5", "prefix-low-bits", frame(append([]byte{byte(nkeys.PrefixByteCurve) | 5}, curveRaw...)))
	for n := 5; n <= 9; n++ {
		add(fmt.Sprintf("ff-tail/seed-%d", n), "ff-tail", userSeed+strings.Repeat("\xff", n))
	}
	add("lowercase/public", "lowercase", strings.ToLower(userPub))
	add("lowercase/seed", "lowercase", strings.ToLower(userSeed))
	add("padding/public", "padding", userPub+"=")
	add("padding/seed", "padding", userSeed+"======")
	add("non-alphabet/public-1", "non-alphabet", userPub[:10]+"1"+userPub[11:])
	add("non-alphabet/seed-space", "non-alphabet", userSeed+" ")
	add("length/public-55", "length", userPub[:55])
	add("length/seed-57", "length", userSeed[:57])
	add("length/empty", "length", "")
	add("crc/public", "crc", userPub[:20]+string("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[(strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", userPub[20])+1)%32])+userPub[21:])
	// Typed values that are not keys: a seed-prefix public key, a private key, an unknown prefix.
	add("wrong-role/seed-prefix", "wrong-role", frame(append([]byte{byte(nkeys.PrefixByteSeed)}, userRaw...)))
	add("wrong-role/private-key", "wrong-role", string(must(user.PrivateKey())))
	add("wrong-role/unknown-prefix", "wrong-role", frame(append([]byte{25 << 3}, userRaw...)))
	add("wrong-role/curve-private-key", "wrong-role", string(must(curves[0].PrivateKey())))
	// A short curve payload: a valid encoding with the X prefix and 10 key bytes.
	add("short-curve-payload/10", "short-curve-payload", frame(append([]byte{byte(nkeys.PrefixByteCurve)}, curveRaw[:10]...)))
	// Go nkeys' small-order list, each entry with the sign bit clear and set: the 8 canonical
	// encodings of the small-order points and 6 non-canonical ones. Go refuses every one.
	for i, h := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		for _, sign := range []byte{0, 0x80} {
			raw := must(hex.DecodeString(h))
			raw[31] |= sign
			add(fmt.Sprintf("small-order/%d-sign-%d", i, sign>>7), "small-order", string(must(nkeys.Encode(nkeys.PrefixByteUser, nkeys.AlgEd25519, raw))))
		}
	}
	for i, h := range []string{
		"0200000000000000000000000000000000000000000000000000000000000000",
		"0700000000000000000000000000000000000000000000000000000000000000",
	} {
		raw := must(hex.DecodeString(h))
		add(fmt.Sprintf("not-a-point/%d", i), "not-a-point", string(must(nkeys.Encode(nkeys.PrefixByteAccount, nkeys.AlgEd25519, raw))))
	}
	// Ed25519 keys whose y is not reduced (y >= p) but which decode as curve points and are not
	// on the small-order list: Go nkeys and the crate both accept them.
	for _, c := range []struct {
		role nkeys.PrefixByte
		h    string
	}{
		{nkeys.PrefixByteUser, "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},     // y = p + 3
		{nkeys.PrefixByteAccount, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},  // y = p + 18
		{nkeys.PrefixByteOperator, "f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}, // y = p + 4, sign bit set
	} {
		raw := must(hex.DecodeString(c.h))
		add("non-canonical-y/"+roleName(c.role)+"-"+c.h[:4], "canonical", string(must(nkeys.Encode(c.role, nkeys.AlgEd25519, raw))))
	}
	// Curve keys have no small-order rule.
	add("curve-zero/public", "canonical", string(must(nkeys.Encode(nkeys.PrefixByteCurve, nkeys.AlgX25519, make([]byte, 32)))))

	// Curve peers of every wrong length, a seed as a peer, and line endings: Go nkeys refuses each
	// in Seal and Open.
	// A box from curves[0] to itself, which curves[0] opens with its own public key as the
	// sender, and with nothing else.
	box := must(curves[0].SealWithRand([]byte("x"), curvePub, newStream("peer nonce")))
	type peerCase struct{ id, class, peer string }
	var peers []peerCase
	for _, n := range []int{0, 1, 55, 57, 58, 60, 64, 100} {
		var b strings.Builder
		for b.Len() < n {
			b.WriteString(curvePub)
		}
		class := "length"
		if n > 56 && n%8 == 1 {
			// One character more than a key: a final group that holds no byte.
			class = "dangling"
		}
		peers = append(peers, peerCase{fmt.Sprintf("length-%d", n), class, b.String()[:n]})
	}
	peers = append(peers,
		peerCase{"seed", "wrong-role", curveSeed},
		peerCase{"appended-A", "dangling", curvePub + "A"},
		peerCase{"appended-AA", "length", curvePub + "AA"},
		peerCase{"appended-AAAAAA", "dangling", curvePub + "AAAAAA"},
		peerCase{"lf-end", "crlf", curvePub + "\n"},
		peerCase{"crlf-end", "crlf", curvePub + "\r\n"},
		peerCase{"cr-middle", "crlf", curvePub[:28] + "\r" + curvePub[28:]},
		peerCase{"user-public", "wrong-role", userPub},
		peerCase{"valid", "canonical", curvePub},
	)
	for _, p := range peers {
		_, sealErr := curves[1].Seal([]byte("x"), p.peer)
		_, openErr := curves[0].Open(box, p.peer)
		o.Peers = append(o.Peers, Peer{ID: p.id, Class: p.class, Peer: p.peer, Seal: sealErr == nil, Open: openErr == nil,
			Valid: nkeys.IsValidPublicCurveKey(p.peer)})
	}
	// Low-order X25519 peers, whose shared secret with any key is all zeros, so they fail the
	// check of RFC 7748 section 6.1: the five low-order u-coordinates of the curve and its twist,
	// the two non-canonical encodings u + p below 2^255, and each with bit 255 set. Seal is
	// curves[1]'s Seal to the peer. Open is curves[1]'s Open, with the peer as the sender, of an
	// xkv1 message built independently of Seal: x/crypto's box.Seal from curves[1]'s raw seed to
	// the peer, after "xkv1" and the nonce.
	lowOrder := []struct{ id, hex string }{
		{"u-0", "0000000000000000000000000000000000000000000000000000000000000000"},
		{"u-1", "0100000000000000000000000000000000000000000000000000000000000000"},
		{"u-p-minus-1", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
		{"order-8-a", "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"},
		{"order-8-b", "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"},
		{"u-0-plus-p", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
		{"u-1-plus-p", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	}
	lowNonces := newStream("low-order peer nonces")
	for _, l := range lowOrder {
		for _, top := range []byte{0, 0x80} {
			raw := must(hex.DecodeString(l.hex))
			raw[31] |= top
			peer := string(must(nkeys.Encode(nkeys.PrefixByteCurve, nkeys.AlgX25519, raw)))
			_, sealErr := curves[1].SealWithRand([]byte("x"), peer, bytes.NewReader(lowNonces.bytes(24)))
			var priv, pub [32]byte
			var nonce [24]byte
			copy(priv[:], must(hex.DecodeString(o.Curve[1].Raw)))
			copy(pub[:], raw)
			copy(nonce[:], lowNonces.bytes(24))
			msg := naclbox.Seal(append([]byte("xkv1"), nonce[:]...), []byte("x"), &nonce, &pub, &priv)
			_, openErr := curves[1].Open(msg, peer)
			o.Peers = append(o.Peers, Peer{ID: fmt.Sprintf("low-order/%s-bit255-%d", l.id, top>>7), Class: "low-order-peer",
				Peer: peer, Seal: sealErr == nil, Open: openErr == nil, Valid: nkeys.IsValidPublicCurveKey(peer)})
		}
	}

	// Ed25519 edge vectors: Go's crypto/ed25519 verdict and Go nkeys' (key parse, then verify).
	verify := func(source, id, expected string, pub, msg, sig []byte) {
		v := Verify{Source: source, ID: id, Expected: expected, PublicKey: hx(pub), Message: hx(msg), Signature: hx(sig)}
		if len(pub) == ed25519.PublicKeySize {
			v.GoCrypto = ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
		}
		v.Encoded = string(must(nkeys.Encode(nkeys.PrefixByteUser, nkeys.AlgEd25519, pub)))
		if kp, err := nkeys.FromPublicKey(v.Encoded); err == nil {
			v.GoNkeysKey = true
			v.GoNkeysSigs = kp.Verify(msg, sig) == nil
		}
		o.Verify = append(o.Verify, v)
	}
	var speccheck []struct {
		Message   string `json:"message"`
		PubKey    string `json:"pub_key"`
		Signature string `json:"signature"`
	}
	must(0, json.Unmarshal(must(os.ReadFile("../tests/data/ed25519/speccheck-cases.json")), &speccheck))
	for i, c := range speccheck {
		verify("ed25519-speccheck", fmt.Sprintf("%d", i), "",
			must(hex.DecodeString(c.PubKey)), must(hex.DecodeString(c.Message)), must(hex.DecodeString(c.Signature)))
	}
	var wycheproof struct {
		TestGroups []struct {
			PublicKey struct {
				Pk string `json:"pk"`
			} `json:"publicKey"`
			Tests []struct {
				TcID   int    `json:"tcId"`
				Msg    string `json:"msg"`
				Sig    string `json:"sig"`
				Result string `json:"result"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	must(0, json.Unmarshal(must(os.ReadFile("../tests/data/ed25519/wycheproof-ed25519_test.json")), &wycheproof))
	for _, g := range wycheproof.TestGroups {
		pub := must(hex.DecodeString(g.PublicKey.Pk))
		for _, t := range g.Tests {
			verify("wycheproof", fmt.Sprintf("%d", t.TcID), t.Result, pub, must(hex.DecodeString(t.Msg)), must(hex.DecodeString(t.Sig)))
		}
	}
	// Crafted: the identity in encodings some Ed25519 libraries refuse (the sign bit set on
	// x = 0, "-0", and y = p + 1), with a signature crypto/ed25519 accepts for any message,
	// since R = [S]B when the key is the identity: R = the base point's encoding, S = 1.
	crafted := []struct{ id, pub string }{
		{"identity-negative-zero", "0100000000000000000000000000000000000000000000000000000000000080"},
		{"identity-y-above-p", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
		{"identity-y-above-p-negative-zero", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	}
	identitySig := must(hex.DecodeString("5866666666666666666666666666666666666666666666666666666666666666" +
		"0100000000000000000000000000000000000000000000000000000000000000"))
	for _, c := range crafted {
		verify("crafted", c.id, "", must(hex.DecodeString(c.pub)), []byte("nkeys"), identitySig)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	enc.SetEscapeHTML(false)
	must(0, enc.Encode(o))
}
