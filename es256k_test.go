package coz

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	json "encoding/json/v2"

	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// secp256k1 constants, hex.
const (
	k1Order = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"
	k1Prime = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"
	k1GenX  = "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"
	k1GenY  = "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"
)

// hexb decodes a hex string, panicking on invalid hex.
func hexb(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Wycheproof ecdsa_secp256k1_sha256 test vectors, trimmed to at most three
// cases per result, S size, and flag combination. Source:
// https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/ecdsa_secp256k1_sha256_test.json
// (commit 878e5366008753df2064d40c49f8e2f50f9c6af7, 476 tests). Wycheproof
// signatures are DER; here they are converted to Coz's raw R || S. Cases whose
// DER is malformed or whose R or S exceeds 32 bytes do not apply to Coz's raw
// format and are omitted; overflow is covered by TestES256kRejectSig.
//
// Wycheproof does not require low-S, but Coz does (see registry.md), so `ok` is
// Wycheproof's result AND S <= N/2. The "high-S" cases are valid ECDSA that Coz
// must reject.
var wycheproofPubs = []string{
	"782c8ed17e3b2a783b5464f33b09652a71c678e05ec51e84e2bcfc663a3de963af9acb4280b8c7f7c42f4ef9aba6245ec1ec1712fd38a0fa96418d8cd6aa6152", // 0
	"b838ff44e5bc177bf21189d0766082fc9d843226887fc9760371100b7ee20a6ff0c9d75bfba7b31a6bca1974496eeb56de357071955d83c4b1badaa0b21832e9", // 1
	"07310f90a9eae149a08402f54194a0f7b4ac427bf8d9bd6c7681071dc47dc36226a6d37ac46d61fd600c0bf1bff87689ed117dda6b0e59318ae010a197a26ca0", // 2
	"bc97e7585eecad48e16683bc4091708e1a930c683fc47001d4b383594f2c4e22705989cf69daeadd4e4e4b8151ed888dfec20fb01728d89d56b3f38f2ae9c8c5", // 3
	"44ad339afbc21e9abf7b602a5ca535ea378135b6d10d81310bdd8293d1df3252b63ff7d0774770f8fe1d1722fa83acd02f434e4fc110a0cc8f6dddd37d56c463", // 4
	"1260c2122c9e244e1af5151bede0c3ae23b54d7c596881d3eebad21f37dd878c5c9a0c1a9ade76737a8811bd6a7f9287c978ee396aa89c11e47229d2ccb552f0", // 5
	"1877045be25d34a1d0600f9d5c00d0645a2a54379b6ceefad2e6bf5c2a3352ce821a532cc1751ee1d36d41c3d6ab4e9b143e44ec46d73478ea6a79a5c0e54159", // 6
	"455439fcc3d2deeceddeaece60e7bd17304f36ebb602adf5a22e0b8f1db46a50aec38fb2baf221e9a8d1887c7bf6222dd1834634e77263315af6d23609d04f77", // 7
	"2e1f466b024c0c3ace2437de09127fed04b706f94b19a21bb1c2acf35cece7180449ae3523d72534e964972cfd3b38af0bddd9619e5af223e4d1a40f34cf9f1d", // 8
	"d30ca4a0ddb6616c851d30ced682c40f83c62758a1f2759988d6763a88f1c0e503a80d5415650d41239784e8e2fb1235e9fe991d112ebb81186cbf0da2de3aff", // 9
	"48969b39991297b332a652d3ee6e01e909b39904e71fa2354a7830c7750baf24b4012d1b830d199ccb1fc972b32bfded55f09cd62d257e5e844e27e57a1594ec", // 10
	"02ef4d6d6cfd5a94f1d7784226e3e2a6c0a436c55839619f38fb4472b5f9ee777eb4acd4eebda5cd72875ffd2a2f26229c2dc6b46500919a432c86739f3ae866", // 11
	"0934a537466c07430e2c48feb990bb19fb78cecc9cee424ea4d130291aa237f0d4f92d23b462804b5b68c52558c01c9996dbf727fccabbeedb9621a400535afa", // 12
	"bb79f61857f743bfa1b6e7111ce4094377256969e4e15159123d9548acc3be6c1f9d9f8860dcffd3eb36dd6c31ff2e7226c2009c4c94d8d7d2b5686bf7abd677", // 13
	"93591827d9e6713b4e9faea62c72b28dfefa68e0c05160b5d6aae88fd2e36c36073f5545ad5af410af26afff68654cf72d45e493489311203247347a890f4518", // 14
	"31ed3081aefe001eb6402069ee2ccc1862937b85995144dba9503943587bf0dada01b8cc4df34f5ab3b1a359615208946e5ee35f98ee775b8ccecd86ccc1650f", // 15
	"7dff66fa98509ff3e2e51045f4390523dccda43a3bc2885e58c248090990eea854c76c2b9adeb6bb571823e07fd7c65c8639cf9d905260064c8e7675ce6d98b4", // 16
	"d533b789a4af890fa7a82a1fae58c404f9a62a50b49adafab349c513b415087401b4171b803e76b34a9861e10f7bc289a066fd01bd29f84c987a10a5fb18c2d4", // 17
	"2ea7133432339c69d27f9b267281bd2ddd5f19d6338d400a05cd3647b157a3853547808298448edb5e701ade84cd5fb1ac9567ba5e8fb68a6b933ec4b5cc84cc", // 18
	"2ea7133432339c69d27f9b267281bd2ddd5f19d6338d400a05cd3647b157a385cab87f7d67bb7124a18fe5217b32a04e536a9845a1704975946cc13a4a337763", // 19
	"8aa2c64fa9c6437563abfbcbd00b2048d48c18c152a2a6f49036de7647ebe82e1ce64387995c68a060fa3bc0399b05cc06eec7d598f75041a4917e692b7f51ff", // 20
	"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", // 21
	"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798b7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777", // 22
	"6e823555452914099182c6b2c1d6f0b5d28d50ccd005af2ce1bba541aa40caff00000001060492d5a5673e0f25d8d50fb7e58c49d86d46d4216955e0aa3d40e1", // 23
	"6e823555452914099182c6b2c1d6f0b5d28d50ccd005af2ce1bba541aa40cafffffffffef9fb6d2a5a98c1f0da272af0481a73b62792b92bde96aa1e55c2bb4e", // 24
	"25afd689acabaed67c1f296de59406f8c550f57146a0b4ec2c97876dfffffffffa46a76e520322dfbc491ec4f0cc197420fc4ea5883d8f6dd53c354bc4f67c35", // 25
	"15f0573de014498f1ee256977a7a21ce5663888d223f841b24495d599a2bd2dfaec48b59fbc8ce644a8d0e5feae572a9dce6d94ab5c1cc04ca5b3d82591aa640", // 26
}

var wycheproofCases = []struct {
	tcID int
	pub  int    // Index into wycheproofPubs.
	msg  string // Hex.
	r, s string // Hex, 32 bytes each.
	ok   bool
	note string
}{
	{1, 0, "", "f80ae4f96cdbc9d853f83d47aae225bf407d51c56b7776cd67d0dc195d99a9dc", "b303e26be1f73465315221f0b331528807a1a9b6eb068ede6eebeaaa49af8a36", false, "valid, high-S, ValidSignature: pseudorandom signature"},
	{2, 0, "4d7367", "109cd8ae0374358984a8249c0a843628f2835ffad1df1a9a69aa2fe72355545c", "ac6f00daf53bd8b1e34da329359b6e08019c5b037fed79ee383ae39f85a159c6", false, "valid, high-S, ValidSignature: pseudorandom signature"},
	{3, 0, "313233343030", "d035ee1f17fdb0b2681b163e33c359932659990af77dca632012b30b27a057b3", "1939d9f3b2858bc13e3474cb50e6a82be44faa71940f876c1cba4c3e989202b6", true, "valid, low-S, ValidSignature: pseudorandom signature"},
	{4, 0, "0000000000000000000000000000000000000000", "4f053f563ad34b74fd8c9934ce59e79c2eb8e6eca0fef5b323ca67d5ac7ed238", "4d4b05daa0719e773d8617dce5631c5fd6f59c9bdc748e4b55c970040af01be5", true, "valid, low-S, ValidSignature: pseudorandom signature"},
	{5, 1, "313233343030", "813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc9832365", "900e75ad233fcc908509dbff5922647db37c21f4afd3203ae8dc4ae7794b0f87", false, "valid, high-S, ValidSignature: signature malleability"},
	{7, 1, "313233343030", "813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc9832365", "6ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba", true, "valid, low-S, ValidSignature: valid"},
	{103, 1, "313233343030", "813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc98323e5", "6ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba", false, "invalid, low-S, ModifiedSignature: modifying last byte of r"},
	{104, 1, "313233343030", "00813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc98323", "6ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba", false, "invalid, low-S, ModifiedSignature: truncated r"},
	{108, 1, "313233343030", "0000000000000000000000000000000000000000000000000000000000000000", "6ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba", false, "invalid, low-S, ModifiedSignature: replacing r with zero"},
	{156, 1, "313233343030", "7ec10863310565a908457fa0f1b87a79bc4fcf10b9e0e4320ac021c106b31ddc", "6ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba", false, "invalid, low-S, ModifiedInteger: replaced r by n - r"},
	{168, 1, "313233343030", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000", false, "invalid, low-S, InvalidSignature: Signature with special case values r=0 and s=0"},
	{169, 1, "313233343030", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000001", false, "invalid, low-S, InvalidSignature: Signature with special case values r=0 and s=1"},
	{171, 1, "313233343030", "0000000000000000000000000000000000000000000000000000000000000000", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", false, "invalid, high-S, InvalidSignature: Signature with special case values r=0 and s=n"},
	{172, 1, "313233343030", "0000000000000000000000000000000000000000000000000000000000000000", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140", false, "invalid, high-S, InvalidSignature: Signature with special case values r=0 and s=n - 1"},
	{173, 1, "313233343030", "0000000000000000000000000000000000000000000000000000000000000000", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142", false, "invalid, high-S, InvalidSignature: Signature with special case values r=0 and s=n + 1"},
	{176, 1, "313233343030", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000000", false, "invalid, low-S, InvalidSignature: Signature with special case values r=1 and s=0"},
	{295, 1, "3235353835", "dd1b7d09a7bd8218961034a39a87fecf5314f00c4d25eb58a07ac85e85eab516", "35138c401ef8d3493d65c9002fe62b43aee568731b744548358996d9cc427e06", true, "valid, low-S, EdgeCaseShamirMultiplication: Edge case for Shamir multiplication"},
	{296, 1, "343236343739373234", "95c29267d972a043d955224546222bba343fc1d4db0fec262a33ac61305696ae", "6edfe96713aed56f8a28a6653f57e0b829712e5eddc67f34682b24f0676b2640", true, "valid, low-S, SpecialCaseHash: special case hash"},
	{297, 1, "37313338363834383931", "28f94a894e92024699e345fe66971e3edcd050023386135ab3939d550898fb25", "cd69c1a42be05a6ee1270c821479251e134c21858d800bda6f4e98b37196238e", false, "valid, high-S, SpecialCaseHash: special case hash"},
	{298, 1, "3130333539333331363638", "be26b18f9549f89f411a9b52536b15aa270b84548d0e859a1952a27af1a77ac6", "8f3e2b05632fc33715572af9124681113f2b84325b80154c044a544dc1a8fa12", false, "valid, high-S, SpecialCaseHash: special case hash"},
	{299, 1, "33393439343031323135", "b1a4b1478e65cc3eafdf225d1298b43f2da19e4bcff7eacc0a2e98cd4b74b114", "e8655ce1cfb33ebd30af8ce8e8ae4d6f7b50cd3e22af51bf69e0a2851760d52b", false, "valid, high-S, SpecialCaseHash: special case hash"},
	{300, 1, "31333434323933303739", "325332021261f1bd18f2712aa1e2252da23796da8a4b1ff6ea18cafec7e171f2", "40b4f5e287ee61fc3c804186982360891eaa35c75f05a43ecd48b35d984a6648", true, "valid, low-S, SpecialCaseHash: special case hash"},
	{304, 1, "36353533323033313236", "a872c744d936db21a10c361dd5c9063355f84902219652f6fc56dc95a7139d96", "400df7575d9756210e9ccc77162c6b593c7746cfb48ac263c42750b421ef4bb9", true, "valid, low-S, SpecialCaseHash: special case hash"},
	{350, 2, "313233343030", "000000000000000000000000000000014551231950b75fc4402da1722fc9baeb", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413e", false, "valid, high-S, ArithmeticError: k*G has a large x-coordinate"},
	{351, 2, "313233343030", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2c", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413e", false, "invalid, high-S, ArithmeticError: r too large"},
	{352, 3, "313233343030", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413e", false, "valid, high-S, ArithmeticError: r,s are large"},
	{353, 4, "313233343030", "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc", "3e9a7582886089c62fb840cf3b83061cd1cff3ae4341808bb5bdee6191174177", true, "valid, low-S, ArithmeticError: r and s^-1 have a large Hamming weight"},
	{354, 5, "313233343030", "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc", "24238e70b431b1a64efdf9032669939d4b77f249503fc6905feb7540dea3e6d2", true, "valid, low-S, ArithmeticError: r and s^-1 have a large Hamming weight"},
	{355, 6, "313233343030", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", true, "valid, low-S, SmallRandS+ArithmeticError: small r and s"},
	{356, 7, "313233343030", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", true, "valid, low-S, SmallRandS+ArithmeticError: small r and s"},
	{357, 8, "313233343030", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000003", true, "valid, low-S, SmallRandS+ArithmeticError: small r and s"},
	{361, 9, "313233343030", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364143", "0000000000000000000000000000000000000000000000000000000000000003", false, "invalid, low-S, ArithmeticError: r is larger than n"},
	{362, 10, "313233343030", "0000000000000000000000000000000000000000000000000000000000000002", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd04917c8", false, "invalid, high-S, ArithmeticError: s is larger than n"},
	{363, 11, "313233343030", "0000000000000000000000000000000000000000000000000000000000000101", "c58b162c58b162c58b162c58b162c58a1b242973853e16db75c8a1a71da4d39d", false, "valid, high-S, ArithmeticError: small r and s^-1"},
	{366, 12, "313233343030", "0000000000000000000000000000000000000000000000000000000000000101", "783266e90f43dafe5cd9b3b0be86de22f9de83677d0f50713a468ec72fcf5d57", true, "valid, low-S, ArithmeticError: small r and 100 bit s^-1"},
	{374, 13, "313233343030", "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c1", "0000000000000000000000000000000000000000000000000000000000000000", false, "invalid, low-S, ArithmeticError: s == 0"},
	{375, 14, "313233343030", "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c1", "419d981c515af8cc82545aac0c85e9e308fbb2eab6acd7ed497e0b4145a18fd9", true, "valid, low-S, ModularInverse+ArithmeticError: edge case modular inverse"},
	{376, 15, "313233343030", "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c1", "1b21717ad71d23bbac60a9ad0baf75b063c9fdf52a00ebf99d022172910993c9", true, "valid, low-S, ModularInverse+ArithmeticError: edge case modular inverse"},
	{377, 16, "313233343030", "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c1", "2f588f66018f3dd14db3e28e77996487e32486b521ed8e5a20f06591951777e9", true, "valid, low-S, ModularInverse+ArithmeticError: edge case modular inverse"},
	{390, 17, "313233343030", "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0", "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c0", false, "invalid, low-S, PointDuplication+ArithmeticError: point at infinity during verify"},
	{427, 18, "313233343030", "32b0d10d8d0e04bc8d4d064d270699e87cffc9b49c5c20730e1c26f6105ddcda", "d612c2984c2afa416aa7f2882a486d4a8426cb6cfc91ed5b737278f9fca8be68", false, "valid, high-S, PointDuplication: point duplication during verification"},
	{428, 19, "313233343030", "32b0d10d8d0e04bc8d4d064d270699e87cffc9b49c5c20730e1c26f6105ddcda", "d612c2984c2afa416aa7f2882a486d4a8426cb6cfc91ed5b737278f9fca8be68", false, "invalid, high-S, PointDuplication: duplication bug"},
	{429, 20, "313233343030", "55555555555555555555555555555554e8e4f44ce51835693ff0ca2ef01215c0", "33333333333333333333333333333332f222f8faefdb533f265d461c29a47373", false, "invalid, low-S, ArithmeticError: comparison with point at infinity "},
	{442, 21, "313233343030", "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023", "2492492492492492492492492492492463cfd66a190a6008891e0d81d49a0952", false, "invalid, low-S, PointDuplication: public key shares x-coordinate with generator"},
	{443, 21, "313233343030", "44a5ad0bd0636d9e12bc9e0a6bdd5e1bba77f523842193b3b82e448e05d5f11e", "2492492492492492492492492492492463cfd66a190a6008891e0d81d49a0952", false, "invalid, low-S, PointDuplication: public key shares x-coordinate with generator"},
	{444, 22, "313233343030", "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023", "2492492492492492492492492492492463cfd66a190a6008891e0d81d49a0952", false, "invalid, low-S, PointDuplication: public key shares x-coordinate with generator"},
	{446, 23, "4d657373616765", "6d6a4f556ccce154e7fb9f19e76c3deca13d59cc2aeb4ecad968aab2ded45965", "53b9fa74803ede0fc4441bf683d56c564d3e274e09ccf47390badd1471c05fb7", true, "valid, low-S, EdgeCasePublicKey: y-coordinate of the public key is small"},
	{447, 23, "4d657373616765", "aad503de9b9fd66b948e9acf596f0a0e65e700b28b26ec56e6e45e846489b3c4", "fff223c5d0765447e8447a3f9d31fd0696e89d244422022ff61a110b2a8c2f04", false, "valid, high-S, EdgeCasePublicKey: y-coordinate of the public key is small"},
	{448, 23, "4d657373616765", "9182cebd3bb8ab572e167174397209ef4b1d439af3b200cdf003620089e43225", "abb88367d15fe62d1efffb6803da03109ee22e90bc9c78e8b4ed23630b82ea9d", false, "valid, high-S, EdgeCasePublicKey: y-coordinate of the public key is small"},
	{449, 24, "4d657373616765", "3854a3998aebdf2dbc28adac4181462ccac7873907ab7f212c42db0e69b56ed8", "c12c09475c772fd0c1b2060d5163e42bf71d727e4ae7c03eeba954bf50b43bb3", false, "valid, high-S, EdgeCasePublicKey: y-coordinate of the public key is large"},
	{451, 24, "4d657373616765", "49fc102a08ca47b60e0858cd0284d22cddd7233f94aaffbb2db1dd2cf08425e1", "5b16fca5a12cdb39701697ad8e39ffd6bdec0024298afaa2326aea09200b14d6", true, "valid, low-S, EdgeCasePublicKey: y-coordinate of the public key is large"},
	{457, 25, "4d657373616765", "db09d8460f05eff23bc7e436b67da563fa4b4edb58ac24ce201fa8a358125057", "46da116754602940c8999c8d665f786c50f5772c0a3cdbda075e77eabc64df16", true, "valid, low-S, EdgeCasePublicKey: x-coordinate of the public key has many trailing 1's"},
	{468, 26, "68656c6c6f2c20776f726c64", "0000000000000000000000000000000000000000000000000000000000000002", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413e", false, "invalid, high-S, ArithmeticError: r = 2, x = 1 is invalid"},
}

// TestES256kWycheproof runs the Wycheproof ecdsa_secp256k1_sha256 vectors above.
func TestES256kWycheproof(t *testing.T) {
	var accepted, rejected int
	for _, c := range wycheproofCases {
		k := &Key{Alg: SEAlg(ES256k), Pub: hexb(wycheproofPubs[c.pub])}
		d := sha256.Sum256(hexb(c.msg))
		sig := append(hexb(c.r), hexb(c.s)...)
		if got := k.Verify(d[:], sig); got != c.ok {
			t.Errorf("tcId %d (%s): Verify = %t, want %t", c.tcID, c.note, got, c.ok)
		}
		if c.ok {
			accepted++
		} else {
			rejected++
		}
	}
	if accepted == 0 || rejected == 0 {
		t.Fatalf("vectors should cover both outcomes; accepted %d, rejected %d", accepted, rejected)
	}
}

// TestES256kKnownKey checks prv = 1, whose public key is the generator G.
func TestES256kKnownKey(t *testing.T) {
	prv := make(B64, 32)
	prv[31] = 1
	k := &Key{Alg: SEAlg(ES256k), Prv: prv}
	if err := k.Correct(); err != nil {
		t.Fatal(err)
	}
	if want := hexb(k1GenX + k1GenY); !bytes.Equal(k.Pub, want) {
		t.Fatalf("pub = %X, want %X", k.Pub, want)
	}
	if !k.Valid() {
		t.Fatal("key should be valid")
	}
}

// TestES256kEmptyDigest checks that ES256k rejects an empty digest, as ES256 does.
func TestES256kEmptyDigest(t *testing.T) {
	for _, alg := range []SigAlg{ES256, ES256k} {
		k, err := NewKey(SEAlg(alg))
		if err != nil {
			t.Fatal(err)
		}
		for _, empty := range []B64{nil, {}} {
			if _, err := k.Sign(empty); err == nil || err.Error() != "ecdsa: hash cannot be empty" {
				t.Errorf("%s: Sign(empty) err = %v", alg, err)
			}
		}
	}

	// A valid signature over the empty digest, made with dcrd directly since
	// Sign now refuses it.
	k, err := NewKey(SEAlg(ES256k))
	if err != nil {
		t.Fatal(err)
	}
	prv, err := parsePrvES256k(k.Prv)
	if err != nil {
		t.Fatal(err)
	}
	sig := ecdsa.Sign(prv, nil)
	r, sv := sig.R(), sig.S()
	var raw [64]byte
	r.PutBytesUnchecked(raw[:32])
	sv.PutBytesUnchecked(raw[32:])
	if k.Verify(nil, raw[:]) {
		t.Error("ES256k: Verify accepted an empty digest")
	}
}

// TestES256kRoundTrip checks ES256k key generation, key JSON, coz sign and verify, deterministic signing, and revoke.
func TestES256kRoundTrip(t *testing.T) {
	k, err := NewKey(SEAlg(ES256k))
	if err != nil {
		t.Fatal(err)
	}
	if len(k.Prv) != 32 || len(k.Pub) != 64 || len(k.Tmb) != 32 {
		t.Fatalf("sizes: prv %d, pub %d, tmb %d", len(k.Prv), len(k.Pub), len(k.Tmb))
	}
	if !k.Valid() || k.Correct() != nil {
		t.Fatal("new key should be valid and correct")
	}

	// Key marshal round trip, through key unmarshal's Correct.
	b, err := Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	k2 := new(Key)
	if err := json.Unmarshal(b, k2); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Pub, k2.Pub) || !bytes.Equal(k.Tmb, k2.Tmb) {
		t.Fatal("key changed over JSON round trip")
	}

	// Sign and verify a coz.
	cz, err := k.SignPayJSON([]byte(fmt.Sprintf(`{"alg":"ES256k","msg":"hi","tmb":%q}`, k.Tmb)))
	if err != nil {
		t.Fatal(err)
	}
	if len(cz.Sig) != 64 {
		t.Fatalf("sig is %d bytes", len(cz.Sig))
	}
	pubOnly := &Key{Alg: k.Alg, Pub: k.Pub, Tmb: k.Tmb}
	if ok, err := pubOnly.VerifyCoz(cz); !ok || err != nil {
		t.Fatalf("VerifyCoz = %t, %v", ok, err)
	}

	// Signing is deterministic.
	d := sha256.Sum256([]byte("msg"))
	s1, err := k.Sign(d[:])
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := k.Sign(d[:])
	if !bytes.Equal(s1, s2) {
		t.Error("ES256k signing should be deterministic")
	}
	if !pubOnly.Verify(d[:], s1) {
		t.Fatal("valid signature should verify")
	}
	d2 := sha256.Sum256([]byte("other"))
	if pubOnly.Verify(d2[:], s1) {
		t.Error("signature should not verify a different digest")
	}

	// Revoke.
	rv, err := k.Revoke()
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := pubOnly.VerifyCoz(rv); !ok || err != nil {
		t.Fatalf("revoke VerifyCoz = %t, %v", ok, err)
	}
	if !k.IsRevoked() {
		t.Error("key should be revoked")
	}
}

// TestES256kRejectSig checks that Verify rejects ES256k signatures with R or S of 0, >= N, or DER encoded.
func TestES256kRejectSig(t *testing.T) {
	k, err := NewKey(SEAlg(ES256k))
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256([]byte("msg"))
	sig, err := k.Sign(d[:])
	if err != nil {
		t.Fatal(err)
	}
	if !k.Verify(d[:], sig) {
		t.Fatal("valid signature should verify")
	}

	zero, order, orderP1 := make([]byte, 32), hexb(k1Order), hexb("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364142")
	max := bytes.Repeat([]byte{0xff}, 32)
	r, s := sig[:32], sig[32:]
	for name, bad := range map[string][]byte{
		"r = 0":     append(append([]byte{}, zero...), s...),
		"s = 0":     append(append([]byte{}, r...), zero...),
		"r = N":     append(append([]byte{}, order...), s...),
		"s = N":     append(append([]byte{}, r...), order...),
		"r = N+1":   append(append([]byte{}, orderP1...), s...),
		"s = N+1":   append(append([]byte{}, r...), orderP1...),
		"r = max":   append(append([]byte{}, max...), s...),
		"s = max":   append(append([]byte{}, r...), max...),
		"r = s = 0": make([]byte, 64),
		"DER":       {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01},
	} {
		if k.Verify(d[:], bad) {
			t.Errorf("%s: should not verify", name)
		}
	}
}

// TestES256kRejectPub checks that ES256k rejects pub with X or Y >= the field prime or of the wrong length.
func TestES256kRejectPub(t *testing.T) {
	good, err := NewKey(SEAlg(ES256k))
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256([]byte("msg"))
	sig, _ := good.Sign(d[:])

	primeX := append(hexb(k1Prime), good.Pub[32:]...) // X = P, not reduced.
	primeY := append(bytes.Clone(good.Pub[:32]), hexb(k1Prime)...)
	for name, pub := range map[string]B64{
		"x = P": primeX,
		"y = P": primeY,
		"short": good.Pub[:63],
		"long":  append(bytes.Clone(good.Pub), 0),
		"empty": {},
	} {
		k := &Key{Alg: SEAlg(ES256k), Pub: pub}
		if k.Verify(d[:], sig) {
			t.Errorf("%s: Verify should be false", name)
		}
		if k.Correct() == nil {
			t.Errorf("%s: Correct should error", name)
		}
		if len(pub) == 0 {
			continue
		}
		j := fmt.Sprintf(`{"alg":"ES256k","pub":%q}`, pub.String())
		if json.Unmarshal([]byte(j), new(Key)) == nil {
			t.Errorf("%s: key Unmarshal should error", name)
		}
	}
}

// TestES256kRejectPrv checks that ES256k rejects prv outside [1, N-1] or of the wrong length, and accepts N-1.
func TestES256kRejectPrv(t *testing.T) {
	one := make(B64, 32)
	one[31] = 1
	for name, prv := range map[string]B64{
		"zero":     make(B64, 32),
		"N":        hexb(k1Order),
		"N+1":      hexb("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364142"),
		"all 0xff": bytes.Repeat([]byte{0xff}, 32),
		"short":    one[:31],
		"long":     append(bytes.Clone(one), 0),
		"empty":    {},
		"nil":      nil,
	} {
		k := &Key{Alg: SEAlg(ES256k), Prv: prv}
		d := sha256.Sum256([]byte("msg"))
		if _, err := k.Sign(d[:]); err == nil {
			t.Errorf("%s: Sign should error", name)
		}
		if k.Valid() {
			t.Errorf("%s: Valid should be false", name)
		}
		if len(prv) != 0 && k.Correct() == nil {
			t.Errorf("%s: Correct should error", name)
		}
	}

	// N-1 is the largest valid prv.
	nm1 := hexb("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140")
	if k := (&Key{Alg: SEAlg(ES256k), Prv: nm1}); k.Correct() != nil || !k.Valid() {
		t.Error("prv = N-1 should be valid")
	}
}

// TestES256kNoCrossVerify checks that ES256k and ES256 signatures do not
// verify under the other alg, even with the same prv and digest.
func TestES256kNoCrossVerify(t *testing.T) {
	d := sha256.Sum256([]byte("msg"))

	// Same prv bytes, different curves.
	prv := make(B64, 32)
	prv[31] = 7
	k1 := &Key{Alg: SEAlg(ES256k), Prv: prv}
	k2 := &Key{Alg: SEAlg(ES256), Prv: prv}
	if err := k1.Correct(); err != nil {
		t.Fatal(err)
	}
	if err := k2.Correct(); err != nil {
		t.Fatal(err)
	}
	s1, err := k1.Sign(d[:])
	if err != nil {
		t.Fatal(err)
	}
	s2, err := k2.Sign(d[:])
	if err != nil {
		t.Fatal(err)
	}
	if !k1.Verify(d[:], s1) || !k2.Verify(d[:], s2) {
		t.Fatal("own signatures should verify")
	}
	if k1.Verify(d[:], s2) {
		t.Error("ES256 signature verified as ES256k")
	}
	if k2.Verify(d[:], s1) {
		t.Error("ES256k signature verified as ES256")
	}
	// Swapping only the alg on a key.
	if (&Key{Alg: SEAlg(ES256), Pub: k1.Pub}).Verify(d[:], s1) {
		t.Error("ES256k pub and signature verified under ES256")
	}
	if (&Key{Alg: SEAlg(ES256k), Pub: k2.Pub}).Verify(d[:], s2) {
		t.Error("ES256 pub and signature verified under ES256k")
	}
	if bytes.Equal(k1.Tmb, k2.Tmb) {
		t.Error("tmb should differ by alg")
	}

	// VerifyCoz refuses a coz for the other alg.
	cz, err := k2.SignPayJSON([]byte(`{"alg":"ES256","msg":"hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := k1.VerifyCoz(cz); ok || err == nil {
		t.Errorf("VerifyCoz of ES256 coz with ES256k key = %t, %v", ok, err)
	}
}
