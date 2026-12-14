package coz

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/ecc/goldilocks"
	"github.com/cloudflare/circl/sign/ed448"
)

// ed448Vector is a seed (`prv`), `pub`, message and signature, all hex. Hex
// strings may contain whitespace.
type ed448Vector struct {
	name, prv, pub, msg, sig string
}

// decode decodes the hex fields of an ed448Vector, ignoring whitespace.
func (v ed448Vector) decode(t *testing.T) (prv, pub, msg, sig B64) {
	t.Helper()
	// dec decodes a hex string, ignoring whitespace.
	dec := func(s string) B64 {
		b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return dec(v.prv), dec(v.pub), dec(v.msg), dec(v.sig)
}

// ed448RFC8032 are the pure Ed448 vectors from RFC 8032 section 7.4, minus the
// one with a context, which Coz does not use.
var ed448RFC8032 = []ed448Vector{
	{
		name: "Blank",
		prv: `
			6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3
			528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b`,
		pub: `
			5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778
			edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180`,
		msg: ``,
		sig: `
			533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f
			2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a
			9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db
			b61149f05a7363268c71d95808ff2e652600`,
	},
	{
		name: "1 octet",
		prv: `
			c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a
			fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e`,
		pub: `
			43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086
			6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480`,
		msg: `03`,
		sig: `
			26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435
			2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb
			cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f
			f3348ab21aa4adafd1d234441cf807c03a00`,
	},
	{
		name: "11 octets",
		prv: `
			cd23d24f714274e744343237b93290f511f6425f98e64459ff203e8985083ffd
			f60500553abc0e05cd02184bdb89c4ccd67e187951267eb328`,
		pub: `
			dcea9e78f35a1bf3499a831b10b86c90aac01cd84b67a0109b55a36e9328b1e3
			65fce161d71ce7131a543ea4cb5f7e9f1d8b00696447001400`,
		msg: `0c3e544074ec63b0265e0c`,
		sig: `
			1f0a8888ce25e8d458a21130879b840a9089d999aaba039eaf3e3afa090a09d3
			89dba82c4ff2ae8ac5cdfb7c55e94d5d961a29fe0109941e00b8dbdeea6d3b05
			1068df7254c0cdc129cbe62db2dc957dbb47b51fd3f213fb8698f064774250a5
			028961c9bf8ffd973fe5d5c206492b140e00`,
	},
	{
		name: "12 octets",
		prv: `
			258cdd4ada32ed9c9ff54e63756ae582fb8fab2ac721f2c8e676a72768513d93
			9f63dddb55609133f29adf86ec9929dccb52c1c5fd2ff7e21b`,
		pub: `
			3ba16da0c6f2cc1f30187740756f5e798d6bc5fc015d7c63cc9510ee3fd44adc
			24d8e968b6e46e6f94d19b945361726bd75e149ef09817f580`,
		msg: `64a65f3cdedcdd66811e2915`,
		sig: `
			7eeeab7c4e50fb799b418ee5e3197ff6bf15d43a14c34389b59dd1a7b1b85b4a
			e90438aca634bea45e3a2695f1270f07fdcdf7c62b8efeaf00b45c2c96ba457e
			b1a8bf075a3db28e5c24f6b923ed4ad747c3c9e03c7079efb87cb110d3a99861
			e72003cbae6d6b8b827e4e6c143064ff3c00`,
	},
	{
		name: "13 octets",
		prv: `
			7ef4e84544236752fbb56b8f31a23a10e42814f5f55ca037cdcc11c64c9a3b29
			49c1bb60700314611732a6c2fea98eebc0266a11a93970100e`,
		pub: `
			b3da079b0aa493a5772029f0467baebee5a8112d9d3a22532361da294f7bb381
			5c5dc59e176b4d9f381ca0938e13c6c07b174be65dfa578e80`,
		msg: `64a65f3cdedcdd66811e2915e7`,
		sig: `
			6a12066f55331b6c22acd5d5bfc5d71228fbda80ae8dec26bdd306743c5027cb
			4890810c162c027468675ecf645a83176c0d7323a2ccde2d80efe5a1268e8aca
			1d6fbc194d3f77c44986eb4ab4177919ad8bec33eb47bbb5fc6e28196fd1caf5
			6b4e7e0ba5519234d047155ac727a1053100`,
	},
	{
		name: "64 octets",
		prv: `
			d65df341ad13e008567688baedda8e9dcdc17dc024974ea5b4227b6530e339bf
			f21f99e68ca6968f3cca6dfe0fb9f4fab4fa135d5542ea3f01`,
		pub: `
			df9705f58edbab802c7f8363cfe5560ab1c6132c20a9f1dd163483a26f8ac53a
			39d6808bf4a1dfbd261b099bb03b3fb50906cb28bd8a081f00`,
		msg: `
			bd0f6a3747cd561bdddf4640a332461a4a30a12a434cd0bf40d766d9c6d458e5
			512204a30c17d1f50b5079631f64eb3112182da3005835461113718d1a5ef944`,
		sig: `
			554bc2480860b49eab8532d2a533b7d578ef473eeb58c98bb2d0e1ce488a98b1
			8dfde9b9b90775e67f47d4a1c3482058efc9f40d2ca033a0801b63d45b3b722e
			f552bad3b4ccb667da350192b61c508cf7b6b5adadc2c8d9a446ef003fb05cba
			5f30e88e36ec2703b349ca229c2670833900`,
	},
	{
		name: "256 octets",
		prv: `
			2ec5fe3c17045abdb136a5e6a913e32ab75ae68b53d2fc149b77e504132d3756
			9b7e766ba74a19bd6162343a21c8590aa9cebca9014c636df5`,
		pub: `
			79756f014dcfe2079f5dd9e718be4171e2ef2486a08f25186f6bff43a9936b9b
			fe12402b08ae65798a3d81e22e9ec80e7690862ef3d4ed3a00`,
		msg: `
			15777532b0bdd0d1389f636c5f6b9ba734c90af572877e2d272dd078aa1e567c
			fa80e12928bb542330e8409f3174504107ecd5efac61ae7504dabe2a602ede89
			e5cca6257a7c77e27a702b3ae39fc769fc54f2395ae6a1178cab4738e543072f
			c1c177fe71e92e25bf03e4ecb72f47b64d0465aaea4c7fad372536c8ba516a60
			39c3c2a39f0e4d832be432dfa9a706a6e5c7e19f397964ca4258002f7c0541b5
			90316dbc5622b6b2a6fe7a4abffd96105eca76ea7b98816af0748c10df048ce0
			12d901015a51f189f3888145c03650aa23ce894c3bd889e030d565071c59f409
			a9981b51878fd6fc110624dcbcde0bf7a69ccce38fabdf86f3bef6044819de11`,
		sig: `
			c650ddbb0601c19ca11439e1640dd931f43c518ea5bea70d3dcde5f4191fe53f
			00cf966546b72bcc7d58be2b9badef28743954e3a44a23f880e8d4f1cfce2d7a
			61452d26da05896f0a50da66a239a8a188b6d825b3305ad77b73fbac0836ecc6
			0987fd08527c1a8e80d5823e65cafe2a3d00`,
	},
	{
		name: "1023 octets",
		prv: `
			872d093780f5d3730df7c212664b37b8a0f24f56810daa8382cd4fa3f77634ec
			44dc54f1c2ed9bea86fafb7632d8be199ea165f5ad55dd9ce8`,
		pub: `
			a81b2e8a70a5ac94ffdbcc9badfc3feb0801f258578bb114ad44ece1ec0e799d
			a08effb81c5d685c0c56f64eecaef8cdf11cc38737838cf400`,
		msg: `
			6ddf802e1aae4986935f7f981ba3f0351d6273c0a0c22c9c0e8339168e675412
			a3debfaf435ed651558007db4384b650fcc07e3b586a27a4f7a00ac8a6fec2cd
			86ae4bf1570c41e6a40c931db27b2faa15a8cedd52cff7362c4e6e23daec0fbc
			3a79b6806e316efcc7b68119bf46bc76a26067a53f296dafdbdc11c77f7777e9
			72660cf4b6a9b369a6665f02e0cc9b6edfad136b4fabe723d2813db3136cfde9
			b6d044322fee2947952e031b73ab5c603349b307bdc27bc6cb8b8bbd7bd32321
			9b8033a581b59eadebb09b3c4f3d2277d4f0343624acc817804728b25ab79717
			2b4c5c21a22f9c7839d64300232eb66e53f31c723fa37fe387c7d3e50bdf9813
			a30e5bb12cf4cd930c40cfb4e1fc622592a49588794494d56d24ea4b40c89fc0
			596cc9ebb961c8cb10adde976a5d602b1c3f85b9b9a001ed3c6a4d3b1437f520
			96cd1956d042a597d561a596ecd3d1735a8d570ea0ec27225a2c4aaff26306d1
			526c1af3ca6d9cf5a2c98f47e1c46db9a33234cfd4d81f2c98538a09ebe76998
			d0d8fd25997c7d255c6d66ece6fa56f11144950f027795e653008f4bd7ca2dee
			85d8e90f3dc315130ce2a00375a318c7c3d97be2c8ce5b6db41a6254ff264fa6
			155baee3b0773c0f497c573f19bb4f4240281f0b1f4f7be857a4e59d416c06b4
			c50fa09e1810ddc6b1467baeac5a3668d11b6ecaa901440016f389f80acc4db9
			77025e7f5924388c7e340a732e554440e76570f8dd71b7d640b3450d1fd5f041
			0a18f9a3494f707c717b79b4bf75c98400b096b21653b5d217cf3565c9597456
			f70703497a078763829bc01bb1cbc8fa04eadc9a6e3f6699587a9e75c94e5bab
			0036e0b2e711392cff0047d0d6b05bd2a588bc109718954259f1d86678a579a3
			120f19cfb2963f177aeb70f2d4844826262e51b80271272068ef5b3856fa8535
			aa2a88b2d41f2a0e2fda7624c2850272ac4a2f561f8f2f7a318bfd5caf969614
			9e4ac824ad3460538fdc25421beec2cc6818162d06bbed0c40a387192349db67
			a118bada6cd5ab0140ee273204f628aad1c135f770279a651e24d8c14d75a605
			9d76b96a6fd857def5e0b354b27ab937a5815d16b5fae407ff18222c6d1ed263
			be68c95f32d908bd895cd76207ae726487567f9a67dad79abec316f683b17f2d
			02bf07e0ac8b5bc6162cf94697b3c27cd1fea49b27f23ba2901871962506520c
			392da8b6ad0d99f7013fbc06c2c17a569500c8a7696481c1cd33e9b14e40b82e
			79a5f5db82571ba97bae3ad3e0479515bb0e2b0f3bfcd1fd33034efc6245eddd
			7ee2086ddae2600d8ca73e214e8c2b0bdb2b047c6a464a562ed77b73d2d841c4
			b34973551257713b753632efba348169abc90a68f42611a40126d7cb21b58695
			568186f7e569d2ff0f9e745d0487dd2eb997cafc5abf9dd102e62ff66cba87`,
		sig: `
			e301345a41a39a4d72fff8df69c98075a0cc082b802fc9b2b6bc503f926b65bd
			df7f4c8f1cb49f6396afc8a70abe6d8aef0db478d4c6b2970076c6a0484fe76d
			76b3a97625d79f1ce240e7c576750d295528286f719b413de9ada3e8eb78ed57
			3603ce30d8bb761785dc30dbc320869e1a00`,
	},
}

// ed448Noble are vectors generated with Paul Miller's noble-curves 2.5.0
// (https://github.com/paulmillr/noble-curves), `ed448` from
// `@noble/curves/ed448.js`, run on Node 24. Each seed is
// SHAKE256("coz ed448 seed <i>", 57 bytes), i = 0, 1, 2, and the message is
// empty, "coz", and SHAKE256("coz ed448 msg", 64 bytes) (the size of a Coz
// `cad`). `pub` is ed448.getPublicKey(seed) and `sig` is ed448.sign(msg, seed)
// with the default empty context. Ed448 is deterministic, so Go must produce the
// same signatures. In the other direction, noble verified Go signatures made by
// this package, see the PR description.
var ed448Noble = []ed448Vector{
	{
		name: "empty message",
		prv: `
			ff230bb71b24571046fda6a69e0d8a2cc8a4f13377c468796f017ae9250f8530
			98d9494c928b5661bca8e1fd6ce21127eff1eae71a65effe10`,
		pub: `
			7d1e98b29c2a8b2e792bb1698d515c56101c14f70ba0afe79698245a36a68e41
			ccd5438bf468d2f7c4db258090f628a58a88bf7b6a7fb0f000`,
		msg: ``,
		sig: `
			d8a4f13a4a9714c58d6aa0101b21950f1bfa1e358dd299834ea69a189c4df327
			f8dd9f4b10af9c8c9040455b15e076fa909f30d3523347978078530f49d010a6
			e3a67f43b646711fa9e33c1ec47698f6554bcc7203632b43aa6b506d1f62b601
			6a143b2694f977832f80c21c5c02abc71a00`,
	},
	{
		name: "short message",
		prv: `
			d0156a7f16a21bda00e3ee73e833f6cacd754a822ae2bcc1fb547675e669a8db
			c2be2b9817ef540cdd2e19427cc38f7afb09ccb7d09dea8bd8`,
		pub: `
			d353d435e1515781c5d39238c85ea7ee9f86d4adbc165f3cb342d7273a017903
			67bd370d7f311980500294001363136d3c461c6df18d57c280`,
		msg: `636f7a`,
		sig: `
			72a4d4f424a2a9c652c0f4cd8efde02f136915b0c9a86548df7175161696e5d2
			42d264c6dc46e4d8b4c058d1f9d18e5fefd1e13c2764d20a00e25b25ea5065a8
			977ca90fe9613b4f866d74dc8853bf0f407b886ef2af39a7a40e1393d1c065d9
			19d1a004416f4cc2f9cb927f14d839d33500`,
	},
	{
		name: "64 byte digest",
		prv: `
			0ca4546900c9a9dc815a92cee8d56c6116181a91d4a11d28e8ccbe9069246876
			7708e3c8f041652c02318a6b85c3f0bcfb8badf596ae849ae1`,
		pub: `
			6ba3bbe3fd141c73d06d00ea44b35e987ecee9b8451735cda986e5cefb0346e3
			e2a7b6611cf149b17b38553c5557061fa2a812a329571e9000`,
		msg: `
			15a1b5167805b101295d4a5a5b1109de01e649c8da96a3eb598dcf40a73e93ec
			097aebe0f5582132d8372d1d48f3ef80039b117e6ff04cd0b84231d06e636d0c`,
		sig: `
			42d575992cab5639c4eb7f4d77a404143a40ae4e7956081d617b508a07247dec
			9f0e845084c2074f28f4149370534d587494e7c0ad8a551e006d8ac153bfd5b8
			0d170603f04178795fa0e7a59cfe8b1b8225ef0179bd8ce2cafce672eaeea08f
			70c6237524c338527c0dbcd826a82ed62e00`,
	},
}

// TestEd448Vectors checks that Ed448 derives pub from prv, signs, and verifies
// as the RFC 8032 section 7.4 and noble-curves vectors specify.
func TestEd448Vectors(t *testing.T) {
	for _, vs := range []struct {
		name string
		v    []ed448Vector
	}{{"RFC8032", ed448RFC8032}, {"noble", ed448Noble}} {
		for _, v := range vs.v {
			t.Run(vs.name+"/"+v.name, func(t *testing.T) {
				prv, pub, msg, sig := v.decode(t)
				k := &Key{Alg: SEAlg(Ed448), Prv: prv}

				if !bytes.Equal(k.calcPub(), pub) {
					t.Fatal("pub derived from prv does not match")
				}
				got, err := k.Sign(msg)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, sig) {
					t.Errorf("Sign\n got %x\nwant %x", got, sig)
				}

				// Consistent fills in pub and tmb from prv.
				if err := k.Consistent(); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(k.Pub, pub) || len(k.Tmb) != 64 {
					t.Error("Consistent did not set pub and tmb")
				}
				if !k.Valid() {
					t.Error("key is not valid")
				}

				pk := &Key{Alg: SEAlg(Ed448), Pub: pub}
				if !pk.Verify(msg, sig) {
					t.Error("valid signature was rejected")
				}
				bad := append(B64{}, sig...)
				bad[0] ^= 1
				if pk.Verify(msg, bad) {
					t.Error("signature with a flipped bit was accepted")
				}
				if len(msg) > 0 {
					m := append(B64{}, msg...)
					m[0] ^= 1
					if pk.Verify(m, sig) {
						t.Error("signature verified for a different message")
					}
				}
			})
		}
	}
}

// TestEd448Context tests that Coz uses pure Ed448 with an empty context: a
// signature with a context, or Ed448ph, does not verify.
func TestEd448Context(t *testing.T) {
	k, err := NewKey(SEAlg(Ed448))
	if err != nil {
		t.Fatal(err)
	}
	d, err := Hash(k.Alg.Hash(), []byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	priv := ed448.NewKeyFromSeed(k.Prv)

	pure := ed448.Sign(priv, d, "")
	if !k.Verify(d, pure) {
		t.Fatal("pure Ed448 signature with an empty context was rejected")
	}
	if s, _ := k.Sign(d); !bytes.Equal(s, pure) {
		t.Error("Sign is not pure Ed448 with an empty context")
	}
	if k.Verify(d, ed448.Sign(priv, d, "ctx")) {
		t.Error("signature with a context was accepted")
	}
	if k.Verify(d, ed448.SignPh(priv, d, "")) {
		t.Error("Ed448ph signature was accepted")
	}
}

// TestEd448SignPay checks that NewKey makes a valid Ed448 key with the sizes
// from registry.md, and tests signing and verifying a coz, and revoking a key.
func TestEd448SignPay(t *testing.T) {
	k, err := NewKey(SEAlg(Ed448))
	if err != nil {
		t.Fatal(err)
	}
	// Sizes from registry.md.
	if len(k.Prv) != 57 || len(k.Pub) != 57 || len(k.Tmb) != 64 {
		t.Errorf("sizes: prv %d, pub %d, tmb %d", len(k.Prv), len(k.Pub), len(k.Tmb))
	}
	if !k.Valid() {
		t.Error("new key is not valid")
	}
	if err := k.Consistent(); err != nil {
		t.Error(err)
	}
	cz, err := k.SignPay(&Pay{Alg: k.Alg, Tmb: k.Tmb, Typ: "test/ed448"})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := k.VerifyCoz(cz); !v || err != nil {
		t.Fatalf("VerifyCoz: %v, %v", v, err)
	}
	if err := cz.Meta(); err != nil || len(cz.Cad) != 64 || len(cz.Sig) != 114 {
		t.Errorf("Meta: %v; cad %d, sig %d", err, len(cz.Cad), len(cz.Sig))
	}

	rv, err := k.Revoke()
	if err != nil {
		t.Fatal(err)
	}
	if v, err := k.VerifyCoz(rv); !v || err != nil {
		t.Errorf("revoke coz: %v, %v", v, err)
	}
	if !k.IsRevoked() {
		t.Error("key is not revoked")
	}
	p := new(Pay)
	if err := p.UnmarshalJSON(rv.Pay); err != nil || p.Now != p.Rvk || p.Rvk != k.Rvk {
		t.Errorf("revoke now %d and rvk %d, key rvk %d: %v", p.Now, p.Rvk, k.Rvk, err)
	}
}

// TestEd448BadLengths tests that wrong lengths error or fail instead of
// panicking in circl, which panics on a wrong-length private key.
func TestEd448BadLengths(t *testing.T) {
	good, err := NewKey(SEAlg(Ed448))
	if err != nil {
		t.Fatal(err)
	}
	d := make(B64, 64)
	sig, err := good.Sign(d)
	if err != nil {
		t.Fatal(err)
	}

	for _, n := range []int{0, 1, 32, 56, 58, 114} {
		prv := &Key{Alg: SEAlg(Ed448), Prv: make(B64, n)}
		if _, err := prv.Sign(d); err == nil {
			t.Errorf("Sign accepted a %d byte prv", n)
		}
		if prv.Valid() {
			t.Errorf("Valid accepted a %d byte prv", n)
		}
		if err := prv.Consistent(); err == nil {
			t.Errorf("Consistent accepted a %d byte prv", n)
		}
		if _, err := prv.Revoke(); err == nil {
			t.Errorf("Revoke accepted a %d byte prv", n)
		}
		pub := &Key{Alg: SEAlg(Ed448), Pub: make(B64, n)}
		if pub.Verify(d, sig) {
			t.Errorf("Verify accepted a %d byte pub", n)
		}
		if err := pub.Consistent(); err == nil {
			t.Errorf("Consistent accepted a %d byte pub", n)
		}
	}

	pub := &Key{Alg: good.Alg, Pub: good.Pub}
	for _, n := range []int{0, 1, 57, 113, 115, 228} {
		if pub.Verify(d, make(B64, n)) {
			t.Errorf("Verify accepted a %d byte sig", n)
		}
	}
	if pub.Verify(d, append(append(B64{}, sig...), 0)) {
		t.Error("Verify accepted a sig with a trailing byte")
	}
	if pub.Verify(d, sig[:113]) {
		t.Error("Verify accepted a truncated sig")
	}

	// Key unmarshal calls Consistent.
	b, err := Marshal(&Key{Alg: SEAlg(Ed448), Prv: make(B64, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if err := new(Key).UnmarshalJSON(b); err == nil {
		t.Error("Key unmarshal accepted a 32 byte prv")
	}
}

// TestEd448InvalidPub tests that pub keys that do not decode to a point on the
// curve are rejected, and that a malleable signature is rejected.
func TestEd448InvalidPub(t *testing.T) {
	good, err := NewKey(SEAlg(Ed448))
	if err != nil {
		t.Fatal(err)
	}
	d := make(B64, 64)
	sig, err := good.Sign(d)
	if err != nil {
		t.Fatal(err)
	}

	// pubY returns a 57 byte Ed448 point encoding for the given y.
	pubY := func(y byte) B64 { // little endian y; the last byte carries the sign of x.
		b := make(B64, 57)
		b[0] = y
		return b
	}
	// y = p + 1 is the non-canonical encoding of y = 1, the identity.
	nonCanonical := make(B64, 57)
	for i := 28; i < 56; i++ {
		nonCanonical[i] = 0xff
	}
	lastByte := append(B64{}, good.Pub...)
	lastByte[56] = 0x01 // The last byte may only be the sign bit of x.

	for name, pub := range map[string]B64{
		"off curve (y=2)": pubY(2),
		"off curve (y=6)": pubY(6),
		"non-canonical y": nonCanonical,
		"unused bits set": lastByte,
		"all 0xff":        bytes.Repeat([]byte{0xff}, 57),
	} {
		k := &Key{Alg: SEAlg(Ed448), Pub: pub}
		if k.Verify(d, sig) {
			t.Errorf("%s: Verify accepted the pub", name)
		}
		if err := k.Consistent(); err == nil {
			t.Errorf("%s: Consistent accepted the pub", name)
		}
	}

	// A canonical encoding of a low-order point is a valid point.
	if err := (&Key{Alg: SEAlg(Ed448), Pub: pubY(1)}).Consistent(); err != nil {
		t.Errorf("the identity is a decodable point: %v", err)
	}

	// S + L satisfies the verification equation but S >= L is malleable. The
	// group order L is from RFC 8032 section 5.2.
	L, _ := new(big.Int).SetString("181709681073901722637330951972001133588410340171829515070372549795146003961539585716195755291692375963310293709091662304773755859649779", 10)
	sLE := slices.Clone(sig[57:])
	slices.Reverse(sLE)
	S := new(big.Int).SetBytes(sLE)
	if S.Cmp(L) >= 0 {
		t.Fatal("generated S is not less than L")
	}
	pub := &Key{Alg: good.Alg, Pub: good.Pub}
	malleable := append(B64{}, sig[:57]...)
	sPlusL := S.Add(S, L).FillBytes(make([]byte, 57))
	slices.Reverse(sPlusL)
	malleable = append(malleable, sPlusL...)
	if pub.Verify(d, malleable) {
		t.Error("signature with S >= L was accepted")
	}
}

// order2Ed448 is the encoding of the order-2 point (0, -1), y = p - 1 =
// 2^448 - 2^224 - 2.
func order2Ed448() B64 {
	b := bytes.Repeat([]byte{0xff}, 57)
	b[0], b[28], b[56] = 0xfe, 0xfe, 0
	return b
}

// TestEd448Cofactored tests that, like Ed25519 (see Test_ed25519LowOrder),
// Ed448 is verified with [4]R = [4]([S]B - [k]A), which accepts low-order A and
// R. A is the identity and R is the order-2 point (0, -1), with S = 0;
// [4]R = [4]([S]B - [k]A) holds but R != [S]B - [k]A, which circl rejects.
func TestEd448Cofactored(t *testing.T) {
	identity := make(B64, 57)
	identity[0] = 1
	sig := make(B64, 114)
	copy(sig, order2Ed448())

	if _, err := goldilocks.FromBytes(order2Ed448()); err != nil {
		t.Fatalf("(0, -1) must decode: %v", err)
	}
	if ed448.Verify(ed448.PublicKey(identity), []byte("coz"), sig, ed448Ctx) {
		t.Error("circl's cofactorless verify accepted the low-order signature")
	}
	k := &Key{Alg: SEAlg(Ed448), Pub: identity}
	if !k.Verify(B64("coz"), sig) {
		t.Error("low-order signature was rejected")
	}

	// S = 0 is accepted, but S = L is not.
	L := goldilocks.Curve{}.Order()
	bad := slices.Clone(sig)
	copy(bad[57:], L[:])
	if k.Verify(B64("coz"), bad) {
		t.Error("S = L was accepted")
	}
}

// signEd448Torsion signs msg with the seed `prv` like RFC 8032, except that
// tA and tR are added to the public key A and the nonce point R. They are
// low-order points, so the cofactored equation still holds. It returns the
// public key and signature. If ph, dom4 has F = 1 and PH(M) = SHAKE256(M, 64)
// is signed.
func signEd448Torsion(t *testing.T, prv, msg B64, tA, tR *goldilocks.Point, ph bool) (pub, sig B64) {
	t.Helper()
	m := msg
	if ph {
		m = sha3.SumSHAKE256(msg, 64)
	}
	c := goldilocks.Curve{}
	h := sha3.NewSHAKE256()
	h.Write(prv)
	var hd [114]byte
	h.Read(hd[:])
	hd[0] &= 0xFC
	hd[56] = 0
	hd[55] |= 0x80
	a := &goldilocks.Scalar{}
	a.FromBytes(hd[:57])

	// hash returns SHAKE256(dom4(0, "") || parts) as a scalar mod L.
	hash := func(parts ...[]byte) *goldilocks.Scalar {
		h := sha3.NewSHAKE256()
		writeDomEd448(h, ph)
		for _, p := range parts {
			h.Write(p)
		}
		var out [114]byte
		h.Read(out[:])
		x := &goldilocks.Scalar{}
		x.FromBytes(out[:])
		return x
	}
	r := hash(hd[57:], m) // The nonce, from the prefix and the message.

	// enc returns the 57 byte encoding of p.
	enc := func(p *goldilocks.Point) B64 {
		b := make(B64, 57)
		if err := p.ToBytes(b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	pub = enc(c.Add(c.ScalarBaseMult(a), tA))
	R := enc(c.Add(c.ScalarBaseMult(r), tR))
	k := hash(R, pub, m)
	S := &goldilocks.Scalar{}
	S.Mul(k, a)
	S.Add(S, r)
	sig = append(R, S[:]...)
	return pub, append(sig, 0)
}

// TestEd448Torsion tests that signatures with a low-order component added to R
// and to A verify, and that an honest signature is unchanged by that path.
func TestEd448Torsion(t *testing.T) {
	o2, err := goldilocks.FromBytes(order2Ed448())
	if err != nil {
		t.Fatal(err)
	}
	id := goldilocks.Curve{}.Identity()
	prv := make(B64, 57)
	prv[0] = 7
	msg := B64("coz")

	for _, sa := range []SigAlg{Ed448, Ed448ph} {
		for name, tt := range map[string]struct{ tA, tR *goldilocks.Point }{
			"honest":   {id, id},
			"mixed R":  {id, o2},
			"mixed A":  {o2, id},
			"mixed AR": {o2, o2},
		} {
			name = string(sa) + "/" + name
			pub, sig := signEd448Torsion(t, prv, msg, tt.tA, tt.tR, sa == Ed448ph)
			k := &Key{Alg: SEAlg(sa), Pub: pub}
			if !k.Verify(msg, sig) {
				t.Errorf("%s: valid signature was rejected", name)
			}
			if k.Verify(append(B64{1}, msg[1:]...), sig) {
				t.Errorf("%s: signature verified for the wrong message", name)
			}
			// circl's cofactorless check rejects a low-order component in R, and
			// ignores one in A.
			circl := ed448.Verify
			if sa == Ed448ph {
				circl = ed448.VerifyPh
			}
			if got := circl(ed448.PublicKey(pub), msg, sig, ed448Ctx); got != (strings.HasSuffix(name, "honest") || strings.HasSuffix(name, "mixed A")) {
				t.Errorf("%s: circl verify is %v", name, got)
			}
		}
	}
}

// TestEd448VerifyMatchesCircl tests that for honest signatures, and for
// signatures with a flipped bit, verifyEd448 agrees with circl.
func TestEd448VerifyMatchesCircl(t *testing.T) {
	for i := range 50 {
		k, err := NewKey(SEAlg(Ed448))
		if err != nil {
			t.Fatal(err)
		}
		msg := bytes.Repeat([]byte{byte(i)}, i)
		sig, err := k.Sign(msg)
		if err != nil {
			t.Fatal(err)
		}
		if !verifyEd448(k.Pub, msg, sig, false) {
			t.Fatalf("%d: honest signature was rejected", i)
		}
		// Flip one bit in R, S, the message and the public key.
		for _, pos := range []int{0, 56, 57, 100} {
			bad := slices.Clone(sig)
			bad[pos] ^= 1
			if got, want := verifyEd448(k.Pub, msg, bad, false), ed448.Verify(ed448.PublicKey(k.Pub), msg, bad, ed448Ctx); got != want || got {
				t.Errorf("%d: bit flip at %d: got %v, circl %v", i, pos, got, want)
			}
		}
		if verifyEd448(k.Pub, append(msg, 0), sig, false) {
			t.Errorf("%d: wrong message verified", i)
		}
	}
}

// ed448phRFC8032 is the Ed448ph "abc" vector from RFC 8032 section 7.5, minus
// the one with a context, which Coz does not use.
var ed448phRFC8032 = ed448Vector{
	name: "abc",
	prv: `
		833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42
		ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49`,
	pub: `
		259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743
		c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880`,
	msg: `616263`,
	sig: `
		822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae38
		1f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd
		433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3
		ad203df7dc7ce360c3cd3696d9d9fab90f00`,
}

// TestEd448phVector tests the RFC 8032 section 7.5 "abc" vector. Coz's digest
// is the message M, here "abc".
func TestEd448phVector(t *testing.T) {
	prv, pub, msg, sig := ed448phRFC8032.decode(t)
	cad := msg
	k := &Key{Alg: SEAlg(Ed448ph), Prv: prv}

	if !bytes.Equal(k.calcPub(), pub) {
		t.Fatal("pub derived from prv does not match")
	}
	got, err := k.Sign(cad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sig) {
		t.Errorf("Sign\n got %x\nwant %x", got, sig)
	}
	if err := k.Consistent(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Pub, pub) || !k.Valid() {
		t.Error("Consistent did not set a valid key")
	}

	pk := &Key{Alg: SEAlg(Ed448ph), Pub: pub}
	if !pk.Verify(cad, sig) {
		t.Error("valid signature was rejected")
	}
	if pk.Verify([]byte("abd"), sig) {
		t.Error("signature verified for a different message")
	}
}

// TestEd448phMatchesCircl tests that Ed448ph signs like circl's SignPh and
// that verifyEd448 agrees with VerifyPh on honest and tampered signatures.
func TestEd448phMatchesCircl(t *testing.T) {
	for i := range 50 {
		k, err := NewKey(SEAlg(Ed448ph))
		if err != nil {
			t.Fatal(err)
		}
		m := bytes.Repeat([]byte{byte(i)}, i)
		cad := m // Coz's digest is circl's message.
		sig, err := k.Sign(cad)
		if err != nil {
			t.Fatal(err)
		}
		// Signing is deterministic, so the signatures are equal.
		want := ed448.SignPh(ed448.NewKeyFromSeed(k.Prv), m, "")
		if !bytes.Equal(sig, want) {
			t.Fatalf("%d: Sign\n got %x\nwant %x", i, sig, want)
		}
		if !k.Verify(cad, sig) || !ed448.VerifyPh(ed448.PublicKey(k.Pub), m, sig, "") {
			t.Fatalf("%d: honest signature was rejected", i)
		}
		for _, pos := range []int{0, 56, 57, 100} {
			bad := slices.Clone(sig)
			bad[pos] ^= 1
			if k.Verify(cad, bad) || ed448.VerifyPh(ed448.PublicKey(k.Pub), m, bad, "") {
				t.Errorf("%d: bit flip at %d was accepted", i, pos)
			}
		}
	}
}

// TestEd448phCrossVerify tests that Ed448 and Ed448ph signatures of the same
// key and digest do not verify as each other, because dom4's flag differs.
func TestEd448phCrossVerify(t *testing.T) {
	ph, err := NewKey(SEAlg(Ed448ph))
	if err != nil {
		t.Fatal(err)
	}
	pure := &Key{Alg: SEAlg(Ed448), Prv: ph.Prv, Pub: ph.Pub}
	cad := []byte("coz")

	sigPh, err := ph.Sign(cad)
	if err != nil {
		t.Fatal(err)
	}
	sigPure, err := pure.Sign(cad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(sigPh, sigPure) {
		t.Fatal("Ed448 and Ed448ph signatures are equal")
	}
	if pure.Verify(cad, sigPh) {
		t.Error("Ed448 verified an Ed448ph signature")
	}
	if ph.Verify(cad, sigPure) {
		t.Error("Ed448ph verified an Ed448 signature")
	}
}

// TestEd448phLowOrderAndMalleable tests that Ed448ph accepts a low-order A and
// R with S = 0 like Ed448, and rejects S >= L.
func TestEd448phLowOrderAndMalleable(t *testing.T) {
	identity := make(B64, 57)
	identity[0] = 1
	sig := make(B64, 114)
	copy(sig, order2Ed448())
	k := &Key{Alg: SEAlg(Ed448ph), Pub: identity}
	cad := []byte("coz")
	if !k.Verify(cad, sig) {
		t.Error("low-order signature was rejected")
	}

	// An honest signature with S + L is malleable and must be rejected.
	h, err := NewKey(SEAlg(Ed448ph))
	if err != nil {
		t.Fatal(err)
	}
	good, err := h.Sign(cad)
	if err != nil {
		t.Fatal(err)
	}
	pub := &Key{Alg: h.Alg, Pub: h.Pub}
	if !pub.Verify(cad, good) {
		t.Fatal("honest signature was rejected")
	}
	sLE := slices.Clone(good[57:])
	slices.Reverse(sLE)
	L, _ := new(big.Int).SetString("181709681073901722637330951972001133588410340171829515070372549795146003961539585716195755291692375963310293709091662304773755859649779", 10)
	sPlusL := new(big.Int).SetBytes(sLE)
	sPlusL.Add(sPlusL, L)
	b := sPlusL.FillBytes(make([]byte, 57))
	slices.Reverse(b)
	if pub.Verify(cad, append(slices.Clone(good[:57]), b...)) {
		t.Error("signature with S >= L was accepted")
	}
}
