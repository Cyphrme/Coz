package coz

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"testing"
)

// mldsaRFC is the id-MLDSA65-Ed25519-SHA512 test vector from RFC 10073
// Appendix E. s is a hedged signature of m with an empty ctx.
var mldsaRFC = struct{ m, sk, pk, s string }{
	"The quick brown fox jumps over the lazy dog.",
	"23a578205289555e65ddf567601cb4715fb593a7796a8f71d668c3bca876d93760e9741f5fb8a68b3c490b93e4aa0e5d82206ef3b8e2242e1bcf4729f2e146aa",
	"9491ea15c863e26fa3c4ba30e00446cff560af06b486922b3cc813381c7a0e8b8f99d3b43fcf2e9c258c0ed1b864591102482191d5f3b0d4cda97ccdc2cfcfca90f8c3cea5f8a38607f0eb00931964afd8de7762e8ff8640f6ec3aeff2a1a1db89214f6f5839e0f07d1763f1b4d8f622f0f05e6c7ff7ac1e230a5ffc580acdb7b94ba000f3019f4be079e58574ffff8f976c4f3a21a3b3a7fe5e222bc22d5a2ec9b5b118d3d9952a9d71971b02b709b3850e74f2ade47865196b095bd3018b6492110c65b0fb34c2fa1e10fa2e9c9101f766f0329cbda4927a439d7f42883dd04943475fe414b95cea16dd25334831e611af0ae01de3d31f157597480e31fda971ab789a47e3caeecc2fcff944703628624bd8d9459264837919adb9c13171104c27cce420b1f7fb14e119bb5951d23e41ac6924481db71948ddf1073816f99bdd68fedef9219ca9d57af8a4d449994e3249dcdbefd5a59fafb8bf000147182909e7b20d33452916a60351c6d2a9b82899c29a127c5d8615daebe384ef67ace94329bc12e873644cb42428ccccfb917763823d09b826922f4709ec78967a203753d20da38bfa45228d93757cecd529a27a60b200f4864d03d40f70c33975af6d3ba770e03e6c26d7a6fe8d6c2b5911221904b6f45c7dd687ac6b8eadba292131fdc58841a76263b97976b9a6ff7a0516459b9200bd3a18bac07fd59d7adc5df1e830b259751877eac0fc4bb6064c18d9e70410aa312a537799b7e1d9fcc532538600175d1eba758eca110ac7bddab5695e0c48a56ea6e02e602f9a1d090b712e0af3d840811ef698cd3fafb648a4d24cf4b7166549be5c704725731624a247d69edea6026e2a294c75bbe0b3593cfabb8087ba3d00585c45f83fff6feb6018b1de2e39a41ff3fc54459b846d0c720509ca032870fe1fb996a304828467749045c82b29790505295d4f4e929f0f3c7ff2fb49c0aa249c462b089d8b3ea942d1d805508705cb94fd8cc183b957c9a17d8bd97c081f0fa68526abde22940df16c3ab72e96364f4e870b7e085a3bb50bfbbe8f7664ee4fd6730001d2de8757fb0fb19fbde26a04b45f2df6ebfa3249976c636e3b51fd515c1004456295a257259c0f4ea51ad8f47d4783259ad39870d465c39c58af0164ac2ceea9a8e85cd8c16e67e9298c96398d0956d4859e731616b55873c5d2509510598ac04b2b9e7fd0051ce446d67a908d97a382a62e65e3d4fc4d4d4325b672e15c588392a24eea01def6731ece04a9bdb957842707baf1037dd937c7cd15fc5e5250ef4243933c9f47f877c0e50004df11472bd6a2d50711e098f3a7afbe78a1bd958020c50bc2e78c8b2cca141ada70f662f488017f437960a7dd649f4ff9075149b0a83a9f48b8f38a3c7c7c4595c3156f977f37da9062fbaa655d6a8e332bb358748c1212037c4c98a2ae667532bc95633943a4789df2b3e4531a39a67ebe025bfe7b14155bbf61551bcdd88eb148f597d6fc5972e306dab4a4d74f2132bb2db83093be9791f20f56410093d591830d8e67d78f18380f0a960b2905692ee66df1f27e95313c3c4ebeff33c9078d97bde63a7510caf31b1705d81fdb573690516b9d63ffaa1d8f559d6305c75a5bc85f4cb2786da97fb9fed79a9e6b9b7f4b6ef42955d5d13a40f983f7bee107bccaae9cb10c5e8458b5cfbc42418a1c6035320ee092d73b430662643c5b733a8c9376bb507af33f5562c7b0676450f1aea83531ca53c142f4d77d88e3a01c34c9bca257edb7f99c562df2f52fb50ed7e9f53f53887bc373a26260c893aa9a6a1d40764ddda8cc1f102649e3f520c8dcf439794c23cd047e0c216fa250243552fb73e937555b8e00ef0fc2dde6710c7f25b55b6c4d9960bdb4dbc4588b93e2c3c2540c0376abe9c6fb45ddca1b64327a03531f31573acf6d0bcd9a1a59e4a962b5af4ef29f4de5891567eacd80f575f9fba578620d2ae54af0656c3213a2e0312b2a0ed02255ce196ce45bfe88329318389e770951690db2a5c2aecd38d2a6ab3794c2069559efdbd7ae3892749d9f20dca60d12e3d45edfedbde106b5d9f1ec8353db5601b22eea34a9d0529abf980641c51e24e996bea818a7c1a9faa3656302c275b208bc89b3296a8e76c746b81f9a9ba34d6220eddefba816811df54b8bc35bdc2b31330988d7556696be0fc786985ddb4a9f1690f5e6ab09346fdb8e095f0d0a5ef8b88e5fa8c16a7c0dd2d0dc91407d998df36a83733d4968e4eb695dae309166b1f23503a420d76e8bea55b4a5376323fffb316b43cd36adc5b009bd3099ae1184550612ced253d9a2eb51c80e62b98e88e1fa5690cab676289a76e2246847339e3a1aa3b08e837d53dd60305e9bd8095f923c7eb0fb72332525017263927510df9509cccb06c651660dd97957a5057452406545114225082b00e0d65db826d2ba3abe2596149c909dfb086b6353c4b0b047b4f42fd29d35c73fad6e50c81e09f2a16555088d933ad27c32c6ae005f734c5d37a4033fe3e14beb2b26dfcae7962a2889f1dc269876a67c52ca90d8dba008ead042739727c507ad85edab0213d46252999c0066a0f43cee7fe4e7df930c8abfca4f594c24caa6c8ee35f2e2fc0e7accceb30e35e4c452a8af92ff6672f236964f7b0c03430572c2beafd3345fcf6718e51aef30c60f4fac9f9580ced1429e3ff3f08eb4499baa86c6cd1413bf183aa8ff83af3dfe7e221422fb16c255b2c479373fcea0299242c814ea188183f83627b13c96303ae121c8dc1e1f1badfcc83ffbd5d8504fda",
	"17187f0325bebc35043816918d982f85c801256c591bb177b2b93e3101409fce9ada23721386a8e15a2b74376779e91b21645639994bee8453746f8bcce8da11a8c3218c81a5b9e839645f26e7a2cea71f6bd27486cf44f98cbcdc93d10e5c8b866e75d8f805f8df6783c6f5dd3846a9ddb8c5168c560e09eccdac65e3c77cbb14468efa310c32ccc2374ae0736a7d704327f11e3c5c74f1a8f3b8174019a4598a5bc7895b4ae7e07f68d27e5f76608b5b94a03237a0e4e5a53f54ec1bddca7be5e33e4d2ec9a4a5fc1c88346e4523d8eab0ca66ebd5af0931b93b5bbc4c53e39c00545c023f9eec9bb5f9380f1a6ec87c32ab8cb0fa0d5b3d3306787e7af9467a3221558143ebdb3462fa1164631897356bb58705501b1c3acdbf5a3a45be9cc2718cbfec015018761a7e1ad3f8e0201671edb795585fb51303917acc30b984478babe6b489179268bb3daf53713703ca34c0d45809c61a647b408c598e241dcb38fb6a0531cb27869c761f4724ffc5d34e0d2668cefb4101e19a47794557403069db8da4d240f34ea35a2d1d234bfa4a7c4c82e23a809ea112b3ca94d17c9f3033dae78aa033cda616f587dd8ca381b7969c3240af4b1d1b52e179dd5f672202e000e645c76055d8c04940e882f794a726927c48c485b90264e8e48bcb472b9fc996e360f8d4a486ce8c534a140cbb74b4bfe2d8de2b788b182015052141dd6ead5a4a0f422ee2eec06698361bf1bd27d7230e9da67adf05e818c428a65b55983562e8673e22c845cf578531c0b6911a8e3c263a24a1963adc0eee73624f9307fde76c20b3ea6fe0cb4044c382c2ba2a2d2aa06b491e049eb8234d27c14435c4b92172fa4ac9ead1f19c72a4c1bc6a2c079790f38feca5fc3a7ce8b6ec9eb61b6d5f8254834e947d2f535464bd8f2edd4cb241cb456f6594839f27cad65c9f838a4570f1861e5c87e227bcbe5af22295db3a3b0cd8275a2436211b420f39226049025451622c2fac05bfbbdc2e901d3e538aa3c3ec06aa7a74eaf62441f7c479000c2537690b626ee4f6e4a64d9982da6a76fcfefc028e015c2dada585e09a29e1f03d1c2a28b53d6c96d7f663c967fdff315934a1cc996ff225d691102f4a0a9297295ffff11a08096acd42b6f4054493ed24d0defecb2784643bc9f1f303517d4dcf6309f847337c45c17c32a68795d516e93f15ddc1051f2f360d55f5651db95fb504d88df0409ad42f9e7015131c0f51c3e13fa242ac87330d4e2558fe79c497fd6e935de37ffeffab9ba7db6fd984d07afdf5c4cf77ee7559a810ce3e8cc915265a1a7baaf69f9620589832d8df84ad89d1a4d6416a4322922af2bd6e1b39e44a323f361526ba954dcc6e5e941c52ad37c9221cde9765cd299b75c839255fc19a0c396b2bdc91aeee9d4a66c736798f3b5aa07cd8decbadef7fe79da169ab0b35150edef8ac1033921544bccc2f79dfdcd67d0154a2ba4cb960cc52355340f0236f7062206aba53087804ce447002ea8151344e02424fdf816c49728fab00a3c59bfd7a4b9793fa235252113043b0d172b16e118f80a3c9de815271ab93cc5e188a235314d36805a183049908be0eb88730b0107ab2a5509d8fede711c8e0b2f93113940b326891f0943ae541b00456720789dcc82c73234475baaa310f676c806229ecd25da7fec86c4306700fcb13f87f326b826278eb68d0aa48d671e7b6f33dbb846025a4019c87ae3d66d031809763fe9a874fcbe3e82722b9bac8ce06ea5defa2fba9a949eb58ef6ddcc2170130e8698bbe89215dd6260d132ecf3cb5655e8b6de73b3d4cc4dd94c2598679f012bda38aec2f5e83d5e86af8fc22d45f3c343764a8e271f005b0de4967aaf430952772a7adffe6321ba738d2bcd4d663d379c148ab84b703d92a1b5156e81328d4a1f3c14c5e7ca673e6f134dc9d8465bae9f070f9d00550e3c387d1d8008052a4bb8f1c13b1b0777ee5e00b95e7778239d21e1f7dd2d4e57dce1e046d2771c90e4232a7f4c59e8d4e112f275cd275a1b0acc9ff3162722c79987fdc8d4a1ab3a7a38543cffdee7ab32ec54e7a8ae95fe767f97d6df09da668e49fa8a2d625e92d5cc394f8d48c11b066a1b834ee3e844cea3bd0a63e4ea612b8cbbff0f0c4b00e20ada00ebf70ec4780b78da433ca68a0b2bf1701a24f9b3ce9de503704b7817b081a3ce49181b7b8f35a3b20ff9941f65e72e8d1623e656e98c0853067dd17204fdcbe8253f88f9bfaf4650b3e6eb9b1120140efd8df4b4abc599112be90f2491972682ccfef27a7997cd507d34136fedf3fc13857961e13f9678c3b9413a3849bd350975b3a54a57466c31c4b9bbd9db992d5a367b00e552e95ad4804c53850e3c8ce0849435638d653d7d276dd9b8c42fe965501832de56beb1d62fdb00fc0e8427b444a50f1ef16351673f34e140ebf6875e705d8eeb92d22994d3d37eb652a89b570b039006b6a5ac67eb696e480b82da389c2c27570606b92b3d871a371c6685308b4b00334c2d61eff9704ba5cce400bb562bbcda09a48ec0948218ba411eb3246fca46c61bd88be51ab495cb56934d09f08feeef03a7c496d0c233e7472360f7cf02d9f1042d1f2e017776294d3e277ccaeedab1350b3500df62a8626e39b1168fd1f4151739a50dec96863e1c1bca11ccb7b33ff60a0330a6ab7f9b93689cbbd022e89b6cabaddb147e9a86b862824ee78a8a9c15633d71d9cb682581548b3096dc31f0dfc8dfa924a5a5eb86fdc79175f43ff05022f416ec10d35b8b0abb37760ee371f3173b3c7af06573037bc1071a1ab69b026671d53479daf873e19a89cd6990f5eae9ec259a90e4a17974a7aa272b38782fb0b0430fd3ec34bfb1f64dad176cb2ba827e7a14d7815cd0810281d59909344399cb98fe59bfbc6623220c4bb2eabe9db26fa1872b69f642fdbeb4a61b2047eafa5e0520ca7cff6c7bb5c682a010d9e8d00c69e96b934d13a640d551721ab8d550135a26cb3b7fe30135ea7f3a6278ee0a1bc2fac2e4127b6c68012728700da88ccf0ff59e33ff4b01227371e765b9fa9b180da280adfcb701c9d6f0701ed68a098c7a0b3a10bce87a4b2757c510f884c1e9ad294152dbfbea6c6d07111e06483c8812cd561984553aa3ef406bb32be8281a7b0cc8af8169fff2f1b916267494b009c11ff8f4ca4c14a183c9f826b3bc566c19ae9a16079702032931fec10d0353e455732276e044cc6eb3cbf010e313affb663ff16b7991b9604e624929779ebd7ee13f9545a8862650fb7500835e0994cb05bcd2d301dd4364f851fc6ea5a8dcbf7dee8d6277d41ccfaa6c97386990abbec6738bdffbe75cadce6c4a084a9aba37885420e398a83a0597ecf110164340156216f8d8c0009d3b768aa82bb52531963bae6856479e3b4cb9ba243b9109bd0cc64e0d920f68581161ba5d156730558a3330c70d540b6c3be7f75ce7bcc34005764ca74596c3851ac7005ad2edc07881e7960eacc6814d8b3f5671a180bb6b6b1c382374ed70b029b1ba5ba7c7398e90120edd56ab73b72dbd3b48d74c9609f80c2474d71f86824dbbad508801c3d8c5dbe49932eaf3bebca03968e109a7b0f0fa29549df6d175333ab29882217d431fc5859474f7bd9ab4eab9d8774e0e5fd65f2dad936af33f52cd1d6872d0ae7d17089436e6d66b7abb653674b1a180f5cd1ed906d818073d32030a5c1f66b61b8b75aed5df912133f3001c467ef1093be4660fbb711ff3f9c9cc461d2462a588db5a158fa2519bad58b36e30441c21cb919814611479c8ffbe5a9024aa236bfa2717b59f887f4f336aa6c0bcb2167b7b0b0954d0d0f31b9ccac50f8ea56143aa4d321c9d7544a8f9a8c99bd64e5c75d39a018e4b876d15a8c8ef94001f1cb310c3c283b00c4d0d49395d923ad82a04ed4c844289202d86e3a6425b431392545d43e5607037b965de33bf2dea607bff27970acbc3a22d9ffdd01351f3f7a1d73c9c446f412c40f99cd273a5765998a81b4eb7c83dd1ed8e8e149efde75ef9f9effc7e14a7a071b94c3e55197a6426c52174398eaff7df875d0ec8fac618d2d2bd8fc2f5bf35245289f050109ad3e850c7a7a583b38c27684b4c114ff2449d23ecbba8dd139d8d122fa7909b56b230190afe0789a4cc8a007a5430cf161d1d302605b3da4b8114d6d3e860ed1777fdbea53bf9af4d9aecdc522c620c8cc49c503229e37448520391e8c891aa6301cac5b9644df250acd928f3c21e8b4394ddbf702174ee5b80d87d69150b5988d7aa4d399152d9c6fe8e36e5a13585918551b6c310667bd905daee8f2b16c5f328e67e44dd9ffa55cb240a811ce50a654f5f442ed1b1408d79a181cd65cd0601902316aef225379e3e6b617137bd6c3042ea7facfd70954f29242de49ce04c8387ca06250ad42a675c329ec0bf06cc276244f5e65259b0f6b3e8c431889c26391e17b97843ac8d690fa056924d4501fcc19c84b4b0f560134caaaa1c682f65a5550a9fd3569ae3790da191f01c4d1f4899f29e4e2045c06c8a75879b0fc0822d36972b4d75d3fa3d42ac35138679165aabef805c92ebc1a3b6d8dadd904072d3132353d4f9eb9142c4a76161b58e00102131f72b9becbcfd1d9fd0e3965798eb4d1d9ee0000000000000000000006101418242d4be430a76bb7184a93be676ec1f2a2a7aaac46dc75087c90f4cad5ed5dce888de46fb37df48a861072de770367ce90a16eefc48cb5b580d7a19b46d21af94a05",
}

// useDeterministicMLDSA makes ML-DSA signing deterministic for one test, so
// fixed sigs can be reproduced, and restores hedged signing afterward.
func useDeterministicMLDSA(t *testing.T) {
	hedged := mldsaSign
	mldsaSign = func(k *mldsa.PrivateKey, m []byte) ([]byte, error) {
		return k.SignDeterministic(m, mldsaOpts)
	}
	t.Cleanup(func() { mldsaSign = hedged })
}

// TestMLDSAKnown checks Go against the RFC 10073 test vector and pins the
// deterministic `sig` of its message by the SHA-256 of the `sig`.
func TestMLDSAKnown(t *testing.T) {
	useDeterministicMLDSA(t)
	m, pk, s := []byte(mldsaRFC.m), hexb(mldsaRFC.pk), hexb(mldsaRFC.s)
	k := &Key{Alg: SEAlg(MLDSA65Ed25519), Prv: hexb(mldsaRFC.sk), Pub: pk}
	if !bytes.Equal(k.calcPub(), pk) {
		t.Error("pub does not match the RFC")
	}
	if !k.Verify(m, s) {
		t.Error("RFC sig should verify")
	}
	sig, err := k.Sign(m)
	if err != nil {
		t.Fatal(err)
	}
	// Ed25519 is deterministic in the RFC too, so its half must match.
	if !bytes.Equal(sig[mldsaSigSize:], s[mldsaSigSize:]) {
		t.Error("Ed25519 half does not match the RFC")
	}
	if h := sha256.Sum256(sig); hex.EncodeToString(h[:]) != "15e1344fb8180408e0dd32b1dd16f71e056ab5ae2591b85856de47bee104f8a3" {
		t.Errorf("deterministic sig changed: SHA-256 %x", h)
	}
}

// TestMLDSAHedged checks that hedged signing gives different sigs of the same
// message each time and that each verifies.
func TestMLDSAHedged(t *testing.T) {
	k := &Key{Alg: SEAlg(MLDSA65Ed25519), Prv: hexb(mldsaRFC.sk), Pub: hexb(mldsaRFC.pk)}
	m := []byte(mldsaRFC.m)
	a, err := k.Sign(m)
	if err != nil {
		t.Fatal(err)
	}
	b, err := k.Sign(m)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Error("hedged sigs of the same message should differ")
	}
	if !k.Verify(m, a) || !k.Verify(m, b) {
		t.Error("hedged sigs should verify")
	}
}

// TestMLDSAReject checks that MLDSA65-Ed25519 rejects a `sig` unless both halves
// verify over the labeled message, and rejects wrong length `prv` and `pub`.
func TestMLDSAReject(t *testing.T) {
	k, err := NewKey(SEAlg(MLDSA65Ed25519))
	if err != nil {
		t.Fatal(err)
	}
	cad := hexb(blsCad)
	sig, err := k.Sign(cad)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Verify(cad, sig) {
		t.Fatal("valid signature should verify")
	}
	flip := func(b B64, i int) B64 { b = bytes.Clone(b); b[i] ^= 1; return b }
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), k.Prv[:mldsaPrvSize])
	if err != nil {
		t.Fatal(err)
	}
	// part signs `msg` with each half, with ML-DSA context ctx.
	part := func(msg []byte, ctx string) B64 {
		a, _ := pq.SignDeterministic(msg, &mldsa.Options{Context: ctx})
		b, _ := signEd25519(k.Prv[mldsaPrvSize:], msg, false)
		return append(a, b...)
	}
	other, err := NewKey(SEAlg(MLDSA65Ed25519))
	if err != nil {
		t.Fatal(err)
	}
	otherSig, err := other.Sign(cad)
	if err != nil {
		t.Fatal(err)
	}

	for name, s := range map[string]B64{
		"ML-DSA flipped": flip(sig, 10),
		"Ed flipped":     flip(sig, mldsaSigSize+10),
		"sig short":      sig[:len(sig)-1],
		"sig long":       append(bytes.Clone(sig), 0),
		"bare cad":       part(cad, ""),
		"no context":     part(mldsaMessage(cad), ""),
		"other ML-DSA":   append(bytes.Clone(otherSig[:mldsaSigSize]), sig[mldsaSigSize:]...),
		"other Ed":       append(bytes.Clone(sig[:mldsaSigSize]), otherSig[mldsaSigSize:]...),
	} {
		if k.Verify(cad, s) {
			t.Errorf("%s: Verify should fail", name)
		}
	}

	bad := &Key{Alg: k.Alg, Pub: k.Pub[:len(k.Pub)-1]}
	if _, err := Thumbprint(bad); err == nil || bad.Verify(cad, sig) {
		t.Error("short pub should fail")
	}
	if _, err := signMLDSA(k.Prv[:63], cad); err == nil || calcPubMLDSA(k.Prv[:63]) != nil {
		t.Error("short prv should fail")
	}
}

// TestMLDSARevoke checks that a revoke carries the large key in the coz's key,
// outside `pay`, under RVK_MAX_SIZE, and that `pub` in `pay` is over the limit.
func TestMLDSARevoke(t *testing.T) {
	k, err := NewKey(SEAlg(MLDSA65Ed25519))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := k.Revoke()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plain.Pay, []byte(`pub`)) {
		t.Error("ML-DSA revoke pay should omit pub")
	}
	cz, err := k.RevokeWithKey()
	if err != nil {
		t.Fatal(err)
	}
	if cz.Key == nil || len(cz.Key.Prv) != 0 {
		t.Fatal("RevokeWithKey should set key without prv")
	}
	b, err := Marshal(cz)
	if err != nil {
		t.Fatal(err)
	}
	got := new(Coz)
	if err := got.UnmarshalJSON(b); err != nil {
		t.Fatal(err)
	}
	if ok, err := got.Key.VerifyCoz(got); !ok || err != nil {
		t.Errorf("revoke should verify with its key: %v, %v", ok, err)
	}

	p := fmt.Sprintf(`{"alg":"MLDSA65-Ed25519","now":1,"rvk":1,"tmb":"%s","pub":"%s"}`, k.Tmb, k.Pub)
	if err := new(Pay).UnmarshalJSON([]byte(p)); !errors.Is(err, ErrRevokeSize) {
		t.Errorf("pub in a revoke pay should exceed RVK_MAX_SIZE, got %v", err)
	}
}

// mldsaVectors returns key "mldsa" and the MLDSA65-Ed25519 cases of
// test/vectors.json, signed with the RFC 10073 secret key. ML-DSA signing is
// deterministic here, so regeneration reproduces the same bytes.
func mldsaVectors() (jsontext.Value, map[string]string, error) {
	hedged := mldsaSign
	mldsaSign = func(k *mldsa.PrivateKey, m []byte) ([]byte, error) {
		return k.SignDeterministic(m, mldsaOpts)
	}
	defer func() { mldsaSign = hedged }()

	prv := hexb(mldsaRFC.sk)
	k := &Key{Alg: SEAlg(MLDSA65Ed25519), Prv: prv, Pub: calcPubMLDSA(prv)}
	if err := k.Thumbprint(); err != nil {
		return nil, nil, err
	}
	keyJSON := func(k *Key) (jsontext.Value, error) {
		return Marshal(struct {
			Alg SEAlg `json:"alg"`
			Pub B64   `json:"pub"`
		}{k.Alg, k.Pub})
	}
	// cozJSON writes `pay`, `sig`, then key, the order of the stored revoke case.
	cozJSON := func(pay string, sig B64, key *Key) (string, error) {
		cz := struct {
			Pay jsontext.Value `json:"pay"`
			Sig B64            `json:"sig"`
			Key jsontext.Value `json:"key,omitempty"`
		}{Pay: jsontext.Value(pay)}
		cz.Sig = sig
		if key != nil {
			b, err := keyJSON(key)
			if err != nil {
				return "", err
			}
			cz.Key = b
		}
		b, err := Marshal(cz)
		return string(b), err
	}
	signPay := func(pay string) (B64, error) {
		cad, err := Hash(SHA512, []byte(pay))
		if err != nil {
			return nil, err
		}
		return k.Sign(cad)
	}

	pay := `{"alg":"MLDSA65-Ed25519"}`
	sig, err := signPay(pay)
	if err != nil {
		return nil, nil, err
	}
	flip := func(b B64, i int) B64 { b = bytes.Clone(b); b[i] ^= 1; return b }
	// Both halves sign the bare `cad`, without the label, so neither may verify.
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), prv[:mldsaPrvSize])
	if err != nil {
		return nil, nil, err
	}
	cad, _ := Hash(SHA512, []byte(pay))
	a, err := pq.SignDeterministic(cad, &mldsa.Options{})
	if err != nil {
		return nil, nil, err
	}
	b, err := signEd25519(prv[mldsaPrvSize:], cad, false)
	if err != nil {
		return nil, nil, err
	}

	const now = 1623132000
	rvkPay := fmt.Sprintf(`{"alg":"MLDSA65-Ed25519","now":%d,"rvk":%d,"tmb":"%s"}`, now, now, k.Tmb)
	rvkSig, err := signPay(rvkPay)
	if err != nil {
		return nil, nil, err
	}
	bigPay := fmt.Sprintf(`{"alg":"MLDSA65-Ed25519","now":%d,"rvk":%d,"tmb":"%s","pub":"%s"}`, now, now, k.Tmb, k.Pub)
	bigSig, err := signPay(bigPay)
	if err != nil {
		return nil, nil, err
	}

	cases := map[string]string{}
	for _, c := range []struct {
		name string
		pay  string
		sig  B64
		key  *Key
	}{
		{"mldsa", pay, sig, nil},
		{"mldsa tampered", `{"alg":"MLDSA65-Ed25519","msg":"x"}`, sig, nil},
		{"mldsa ML-DSA flipped", pay, flip(sig, 10), nil},
		{"mldsa Ed flipped", pay, flip(sig, mldsaSigSize+10), nil},
		{"mldsa sig short", pay, sig[:len(sig)-1], nil},
		{"mldsa bare cad", pay, append(a, b...), nil},
		{"mldsa revoke", rvkPay, rvkSig, &Key{Alg: k.Alg, Pub: k.Pub}},
		{"mldsa revoke pub in pay", bigPay, bigSig, nil},
	} {
		if cases[c.name], err = cozJSON(c.pay, c.sig, c.key); err != nil {
			return nil, nil, err
		}
	}
	kj, err := keyJSON(k)
	return kj, cases, err
}
