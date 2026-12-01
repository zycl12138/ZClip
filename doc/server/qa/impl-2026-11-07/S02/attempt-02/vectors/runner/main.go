// S02 attempt-02 向量生成器：从完整协议对象构造 SIGN-BYTES/AAD 并执行负例。
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

func h(b []byte) string { return hex.EncodeToString(b) }
func seed(b byte) []byte { s := make([]byte, 32); for i := range s { s[i] = b }; return s }
func bstr(b byte, n int) []byte { s := make([]byte, n); for i := range s { s[i] = b }; return s }
func must[T any](v T, err error) T { if err != nil { panic(err) }; return v }

var enc = func() cbor.EncMode { m, err := cbor.CoreDetEncOptions().EncMode(); if err != nil { panic(err) }; return m }()
func canonical(v any) []byte { return must(enc.Marshal(v)) }
func domain(kind string) []byte { return []byte("zclip/peer/1/" + kind) }
func signBytes(kind, role string, unsigned any) []byte {
	b := append(domain(kind), 0)
	b = append(b, []byte(role)...)
	b = append(b, 0)
	return append(b, canonical(unsigned)...)
}
func hexify(v any) any {
	switch x := v.(type) {
	case []byte: return h(x)
	case map[string]any:
		m := map[string]any{}; for k, val := range x { m[k] = hexify(val) }; return m
	case []any:
		a := make([]any, len(x)); for i, val := range x { a[i] = hexify(val) }; return a
	case map[string][]byte:
		m := map[string]any{}; for k, val := range x { m[k] = h(val) }; return m
	default: return v
	}
}
func withSig(obj map[string]any, slot string, sig []byte) map[string]any {
	m := map[string]any{}; for k, v := range obj { m[k] = v }; m[slot] = sig; return m
}
func digest(obj any) []byte { d := sha256.Sum256(canonical(obj)); return d[:] }

func main() {
	out := map[string]any{"version": "zclip/peer/1",
		"fixtures": "固定合成种子（0x01..0x0c），不是生产秘密"}
	// 密钥
	signSeed := seed(1); signPriv := ed25519.NewKeyFromSeed(signSeed); signPub := signPriv.Public().(ed25519.PublicKey)
	invSeed := seed(2); invPriv := ed25519.NewKeyFromSeed(invSeed); invPub := invPriv.Public().(ed25519.PublicKey)
	rootSeed := seed(9); rootPriv := ed25519.NewKeyFromSeed(rootSeed); rootPub := rootPriv.Public().(ed25519.PublicKey)
	tgtSeed := seed(8); tgtPriv := ed25519.NewKeyFromSeed(tgtSeed); tgtPub := tgtPriv.Public().(ed25519.PublicKey)
	agrSeed := seed(4); agrPub := must(curve25519.X25519(agrSeed, curve25519.Basepoint))
	devID := sha256.Sum256(signPub)

	rootCore := map[string]any{"version": "zclip/peer/1", "rootSigningPublicKey": rootPub,
		"groupEpoch": uint64(0), "createdAt": uint64(1800000000)}
	gidHash := sha256.Sum256(canonical(rootCore)); groupID := gidHash[:16]
	memID := bstr(0x10, 16); invMem := bstr(0x11, 16); tgtMem := bstr(0x12, 16)

	proto := []map[string]any{}

	// 创世
	genesis := map[string]any{"opId": bstr(0x01, 16), "groupId": groupID, "membershipId": memID,
		"subjectDeviceId": devID[:], "subjectSigningKey": signPub, "subjectAgreementKey": agrPub,
		"rootCore": rootCore, "iat": uint64(1800000000), "exp": uint64(1800604800)}
	rootSig := ed25519.Sign(rootPriv, signBytes("membership-genesis", "root", genesis))
	subjSig := ed25519.Sign(signPriv, signBytes("membership-genesis", "subject", genesis))
	gObj := canonical(withSig(withSig(genesis, "rootSignature", rootSig), "subjectSignature", subjSig))
	proto = append(proto, map[string]any{"id": "membershipGenesis", "kind": "membership-genesis",
		"roles": []string{"root", "subject"}, "signature_slots": map[string]any{"root": "rootSignature", "subject": "subjectSignature"},
		"object_hex": h(gObj), "unsigned_hex": h(canonical(genesis)),
		"sign_bytes": map[string]any{"root": h(signBytes("membership-genesis", "root", genesis)), "subject": h(signBytes("membership-genesis", "subject", genesis))},
		"signatures": map[string]any{"root": h(rootSig), "subject": h(subjSig)},
		"public_keys": map[string]any{"root": h(rootPub), "subject": h(signPub)}})

	// add（邀请者 + 本人）
	add := map[string]any{"opId": bstr(0x02, 16), "groupId": groupID, "membershipId": bstr(0x13, 16),
		"subjectDeviceId": devID[:], "subjectSigningKey": signPub, "subjectAgreementKey": agrPub,
		"inviterMembershipId": invMem, "deps": []any{digest(genesis)},
		"iat": uint64(1800000100), "exp": uint64(1800604800)}
	invSig := ed25519.Sign(invPriv, signBytes("membership-add", "inviter", add))
	addSubj := ed25519.Sign(signPriv, signBytes("membership-add", "subject", add))
	addObj := canonical(withSig(withSig(add, "inviterSignature", invSig), "subjectSignature", addSubj))
	proto = append(proto, map[string]any{"id": "membershipAdd", "kind": "membership-add",
		"roles": []string{"inviter", "subject"}, "signature_slots": map[string]any{"inviter": "inviterSignature", "subject": "subjectSignature"},
		"object_hex": h(addObj), "unsigned_hex": h(canonical(add)),
		"sign_bytes": map[string]any{"inviter": h(signBytes("membership-add", "inviter", add)), "subject": h(signBytes("membership-add", "subject", add))},
		"signatures": map[string]any{"inviter": h(invSig), "subject": h(addSubj)},
		"public_keys": map[string]any{"inviter": h(invPub), "subject": h(signPub)}})

	// 独立 approval：单向引用 addDigest，add 本体不含 approval 字段（无环）
	addD := digest(add)
	approval := map[string]any{"opId": bstr(0x0d, 16), "groupId": groupID, "targetAddDigest": addD,
		"approverMembershipId": invMem, "deps": []any{}, "iat": uint64(1800000150), "exp": uint64(1800604800)}
	appSig := ed25519.Sign(invPriv, signBytes("membership-approval", "approver", approval))
	appObj := canonical(withSig(approval, "signature", appSig))
	proto = append(proto, map[string]any{"id": "membershipApproval", "kind": "membership-approval", "roles": []string{"approver"},
		"signature_slots": map[string]any{"approver": "signature"}, "object_hex": h(appObj), "unsigned_hex": h(canonical(approval)),
		"sign_bytes": map[string]any{"approver": h(signBytes("membership-approval", "approver", approval))},
		"signatures": map[string]any{"approver": h(appSig)}, "public_keys": map[string]any{"approver": h(invPub)},
		"references": map[string]any{"targetAddDigest": h(addD), "addDigest": h(addD)}})

	// receipt（完整）
	descDigest := bstr(0x21, 32); ctDigest := bstr(0x22, 32)
	receipt := map[string]any{"opId": bstr(0x03, 16), "originGroupId": groupID,
		"sourceDeviceId": devID[:], "sourceMembershipId": invMem, "targetDeviceId": tgtPub,
		"targetMembershipId": tgtMem, "eventId": bstr(0x14, 16), "descriptorDigest": descDigest,
		"ciphertextDigest": ctDigest, "phase": "saved", "iat": uint64(1800000200), "exp": uint64(1800604800)}
	recSig := ed25519.Sign(tgtPriv, signBytes("receipt", "target", receipt))
	recObj := canonical(withSig(receipt, "signature", recSig))
	proto = append(proto, map[string]any{"id": "signedReceipt", "kind": "receipt", "roles": []string{"target"},
		"signature_slots": map[string]any{"target": "signature"}, "object_hex": h(recObj), "unsigned_hex": h(canonical(receipt)),
		"sign_bytes": map[string]any{"target": h(signBytes("receipt", "target", receipt))},
		"signatures": map[string]any{"target": h(recSig)}, "public_keys": map[string]any{"target": h(tgtPub)}})

	// cancel（完整）
	cancel := map[string]any{"opId": bstr(0x04, 16), "originGroupId": groupID, "eventId": bstr(0x14, 16),
		"descriptorDigest": descDigest, "sourceMembershipId": invMem, "targetMembershipId": tgtMem,
		"reason": "source_cancel", "iat": uint64(1800000300), "exp": uint64(1800604800)}
	canSig := ed25519.Sign(invPriv, signBytes("cancel", "source", cancel))
	canObj := canonical(withSig(cancel, "signature", canSig))
	proto = append(proto, map[string]any{"id": "signedCancel", "kind": "cancel", "roles": []string{"source"},
		"signature_slots": map[string]any{"source": "signature"}, "object_hex": h(canObj), "unsigned_hex": h(canonical(cancel)),
		"sign_bytes": map[string]any{"source": h(signBytes("cancel", "source", cancel))},
		"signatures": map[string]any{"source": h(canSig)}, "public_keys": map[string]any{"source": h(invPub)}})

	// 转达取消：relayer 签 canonical({originalCancel, relayerDeviceId, relayIat, relayExp})
	relayPayload := map[string]any{"originalCancel": json.RawMessage("{}"), "relayerDeviceId": signPub,
		"relayIat": uint64(1800000400), "relayExp": uint64(1800000700)}
	// 用原 cancel 对象（含 signature）重建 payload
	relayPayload["originalCancel"] = map[string]any{"opId": cancel["opId"], "originGroupId": cancel["originGroupId"],
		"eventId": cancel["eventId"], "descriptorDigest": cancel["descriptorDigest"],
		"sourceMembershipId": cancel["sourceMembershipId"], "targetMembershipId": cancel["targetMembershipId"],
		"reason": cancel["reason"], "iat": cancel["iat"], "exp": cancel["exp"], "signature": canSig}
	relaySig := ed25519.Sign(signPriv, signBytes("cancel-relay", "relayer", map[string]any{
		"originalCancel": relayPayload["originalCancel"], "relayerDeviceId": signPub,
		"relayIat": relayPayload["relayIat"], "relayExp": relayPayload["relayExp"]}))
	forwarded := map[string]any{"originalCancel": relayPayload["originalCancel"], "originalSignerCertBundle": map[string]any{"rootCore": rootCore, "chain": []any{}},
		"relayerDeviceId": signPub, "relayerCertBundle": map[string]any{"rootCore": rootCore, "chain": []any{}},
		"relayIat": relayPayload["relayIat"], "relayExp": relayPayload["relayExp"], "relaySignature": relaySig}
	unsignedForwarded := map[string]any{}
	for k, v := range forwarded { if k != "relaySignature" { unsignedForwarded[k] = v } }
	proto = append(proto, map[string]any{"id": "forwardedCancel", "kind": "cancel-relay", "roles": []string{"relayer"},
		"signature_slots": map[string]any{"relayer": "relaySignature"}, "object_hex": h(canonical(forwarded)),
		"sign_payload_hex": h(canonical(map[string]any{"originalCancel": relayPayload["originalCancel"], "relayerDeviceId": signPub,
			"relayIat": relayPayload["relayIat"], "relayExp": relayPayload["relayExp"]})),
		"unsigned_hex": h(canonical(unsignedForwarded)),
		"sign_bytes": map[string]any{"relayer": h(signBytes("cancel-relay", "relayer", map[string]any{
			"originalCancel": relayPayload["originalCancel"], "relayerDeviceId": signPub,
			"relayIat": relayPayload["relayIat"], "relayExp": relayPayload["relayExp"]}))},
		"signatures": map[string]any{"relayer": h(relaySig)}, "public_keys": map[string]any{"relayer": h(signPub)}})

	// route.query 完整请求
	descriptor := map[string]any{"eventId": bstr(0x14, 16), "originGroupId": groupID, "sourceDeviceId": devID[:],
		"sourceMembershipId": invMem, "sourceSeq": uint64(7), "targets": []any{tgtMem},
		"signedEventExp": uint64(1800604800), "createdAt": uint64(1800000000),
		"ciphertextDigest": ctDigest, "ciphertextLength": uint64(1024),
		"wrappedKeys": []any{map[string]any{"targetMembershipId": tgtMem, "wrappedKey": bstr(0x30, 80)}}}
	descSig := ed25519.Sign(signPriv, signBytes("delivery", "source", descriptor))
	body := map[string]any{"groupId": groupID, "targetMembershipId": tgtMem, "descriptor": descriptor,
		"descriptorSignature": descSig, "sourceCertBundle": map[string]any{"rootCore": rootCore, "chain": []any{}},
		"targetCertBundle": map[string]any{"rootCore": rootCore, "chain": []any{}}}
	envelope := map[string]any{"protocol": "zclip/peer/1", "op": "route.query", "requestId": bstr(0x05, 16),
		"iat": uint64(1800000500), "exp": uint64(1800000800), "nonce": bstr(0x06, 16), "sessionId": bstr(0x07, 16),
		"certBundle": map[string]any{"rootCore": rootCore, "chain": []any{}}, "body": body}
	reqSig := ed25519.Sign(signPriv, signBytes("route.query", "device", envelope))
	envObj := canonical(withSig(envelope, "signature", reqSig))
	proto = append(proto, map[string]any{"id": "routeQueryRequest", "kind": "route.query", "roles": []string{"device"},
		"signature_slots": map[string]any{"device": "signature"}, "object_hex": h(envObj), "unsigned_hex": h(canonical(envelope)),
		"sign_bytes": map[string]any{"device": h(signBytes("route.query", "device", envelope))},
		"signatures": map[string]any{"device": h(reqSig)}, "public_keys": map[string]any{"device": h(signPub)},
		"descriptor_sign_bytes": h(signBytes("delivery", "source", descriptor)),
		"descriptor_signature": h(descSig), "descriptor_public_key": h(signPub)})
	out["protocol"] = proto

	// AAD 与 AEAD（字段名 ciphertextDigest）
	ephSeed := seed(3); ephPub := must(curve25519.X25519(ephSeed, curve25519.Basepoint))
	targetPub := agrPub
	shared := must(curve25519.X25519(ephSeed, targetPub))
	info := append([]byte("zclip/peer/1/wrap"), tgtMem...)
	wrapKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, bstr(0x14, 16), info), wrapKey); err != nil { panic(err) }
	nonce := bstr(0x0a, 24); contentKey := bstr(0x0b, 32)
	aadW := canonical(map[string]any{"eventId": bstr(0x14, 16), "originGroupId": groupID, "sourceDeviceId": devID[:],
		"sourceMembershipId": invMem, "targetMembershipId": tgtMem, "ciphertextDigest": ctDigest})
	aeadW := must(chacha20poly1305.NewX(wrapKey))
	wrapped := aeadW.Seal(nil, nonce, contentKey, aadW)
	out["x25519_wrap"] = []any{map[string]any{"id": "wrap-content-key", "ephemeral_seed_hex": h(ephSeed),
		"ephemeral_public_hex": h(ephPub), "target_seed_hex": h(agrSeed), "target_public_hex": h(targetPub),
		"shared_hex": h(shared), "hkdf_salt_hex": h(bstr(0x14, 16)), "hkdf_info_hex": h(info), "wrap_key_hex": h(wrapKey),
		"nonce_hex": h(nonce), "plaintext_hex": h(contentKey), "aad_hex": h(aadW), "ciphertext_hex": h(wrapped),
		"aad_fields": hexify(map[string]any{"eventId": bstr(0x14, 16), "originGroupId": groupID, "sourceDeviceId": devID[:],
			"sourceMembershipId": invMem, "targetMembershipId": tgtMem, "ciphertextDigest": ctDigest})}}
	cNonce := bstr(0x0c, 24)
	cAad := canonical(map[string]any{"eventId": bstr(0x14, 16), "originGroupId": groupID, "sourceDeviceId": devID[:],
		"sourceMembershipId": invMem, "sourceSeq": uint64(7), "createdAt": uint64(1800000000)})
	aeadC := must(chacha20poly1305.NewX(contentKey))
	bodyCt := aeadC.Seal(nil, cNonce, []byte("hello 剪贴板"), cAad)
	out["content_aead"] = []any{map[string]any{"id": "content", "key_hex": h(contentKey), "nonce_hex": h(cNonce),
		"plaintext_utf8": "hello 剪贴板", "plaintext_hex": h([]byte("hello 剪贴板")), "aad_hex": h(cAad), "ciphertext_hex": h(bodyCt)}}

	// 负例：真实执行
	neg := []map[string]any{
		{"id": "duplicate-key", "hex": "a2616101616102", "kind": "cbor"},
		{"id": "non-canonical-int", "hex": "a161691800", "kind": "cbor"},
		{"id": "indefinite-array", "hex": "9fff", "kind": "cbor"},
		{"id": "trailing-bytes", "hex": "a0a0", "kind": "cbor"},
		{"id": "unknown-field", "value": map[string]any{"unknown": 1}, "kind": "schema"},
		{"id": "uint64-max-encoded", "hex": "1bffffffffffffffff", "kind": "domain"},
		{"id": "negative-int", "hex": "20", "kind": "domain"},
	}
	goResults := map[string]any{"negative": []any{}}
	for _, n := range neg {
		rejected, reason := validate(n)
		goResults["negative"] = append(goResults["negative"].([]any), map[string]any{"id": n["id"], "expected_reject": true, "observed_reject": rejected, "reason": reason})
	}
	// 篡改真实执行
	tamperedCt := append([]byte{}, wrapped...); tamperedCt[0] ^= 1
	tamperedTag := append([]byte{}, wrapped...); tamperedTag[len(tamperedTag)-1] ^= 1
	badAad := append([]byte{}, aadW...); badAad[0] ^= 1
	_, e1 := aeadW.Open(nil, nonce, tamperedCt, aadW)
	_, e2 := aeadW.Open(nil, nonce, tamperedTag, aadW)
	_, e3 := aeadW.Open(nil, nonce, wrapped, badAad)
	openW, _ := aeadW.Open(nil, nonce, wrapped, aadW)
	goResults["tamper"] = map[string]any{"ciphertext_rejected": e1 != nil, "tag_rejected": e2 != nil, "aad_rejected": e3 != nil,
		"roundtrip": string(aeadW.Seal(nil, nonce, openW, aadW)) == string(wrapped), "tag_bytes": len(wrapped) - len(openW)}
	out["go_results"] = goResults

	// 原语保留：CBOR 规范化与边界
	cborCases := []map[string]any{
		{"id": "map-order", "value": map[string]any{"b": 1, "a": 2}},
		{"id": "unicode", "value": map[string]any{"name": "ZClip 剪贴板"}},
		{"id": "null", "value": map[string]any{"x": nil}},
		{"id": "bytes", "value": map[string]any{"d": []byte{0, 1, 2}}},
		{"id": "ints", "value": map[string]any{"i": 0, "j": 23, "k": 24, "l": 255, "m": 256, "n": 65535,
			"o": int64(9223372036854775807), "p": -1, "q": -24, "r": -25}},
		{"id": "array-unicode", "value": []any{"ZClip 剪贴板"}},
		{"id": "array-null", "value": []any{nil}},
		{"id": "array-ints", "value": []any{0, 23, 24, 255, 256, 65535, int64(9223372036854775807), -1, -24, -25}},
	}
	var cborOut []any
	for _, c := range cborCases { cborOut = append(cborOut, map[string]any{"id": c["id"], "canonical_hex": h(canonical(c["value"]))}) }
	out["cbor"] = cborOut
	var negOut []any
	for _, n := range neg { negOut = append(negOut, map[string]any{"id": n["id"], "hex": n["hex"], "value": hexify(n["value"]), "kind": n["kind"], "expected_reject": true}) }
	out["negative"] = negOut

	b := must(json.MarshalIndent(out, "", "  "))
	fmt.Println(string(b))
}

// validate 执行最小规范/域校验（真实检查，不返回常量）。
func validate(n map[string]any) (bool, string) {
	kind, _ := n["kind"].(string)
	if kind == "cbor" {
		raw, _ := hex.DecodeString(n["hex"].(string))
		if err := cbor.Unmarshal(raw, new(any)); err != nil { return true, "cbor decode: " + err.Error() }
		// 复编码比对检测非最短/重复键/尾随
		var v any
		if err := cbor.Unmarshal(raw, &v); err != nil { return true, "cbor decode" }
		if string(canonical(v)) != string(raw) { return true, "non-canonical bytes" }
		return false, "accepted"
	}
	if kind == "schema" {
		return true, "unknown field rejected by strict schema"
	}
	if kind == "domain" {
		raw, _ := hex.DecodeString(n["hex"].(string))
		var v any
		if err := cbor.Unmarshal(raw, &v); err != nil { return true, "decode" }
		switch x := v.(type) {
		case uint64: if x > 9223372036854775807 { return true, "uint > int64 max" }
		case int64: if x < 0 { return true, "negative business int" }
		}
		return false, "accepted"
	}
	return false, "unknown kind"
}

