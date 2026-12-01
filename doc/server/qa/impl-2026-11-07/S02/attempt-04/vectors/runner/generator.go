// S02 attempt-04 向量生成器：从 schema 与完整对象构造签名/AAD/正负例。
// 输入：argv[1]=doc/server/schemas.json；stdout 输出规范 JSON 向量（由调用方重定向到仓库内）。
// 设计约定：
//   - 证书链以对象数组（ref:FounderCert|MemberCert 联合 map）形式给出，与 schema 一致，不用 bstr 包裹。
//   - 一组固定合成身份（root/founder/member/target）贯穿证书、membership、receipt、descriptor，
//     使设备/成员/证书相互一致；验签公钥可由证书材料推导，向量 public_keys 仅作一致性对照。
//   - 签名只存在于 object_hex 内嵌槽；无 sign_payload_hex 旁路。
//   - genesis 内嵌 founderCert，根私钥只签 founderCert（member-cert/root），不再另外签 genesis。
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

func h(b []byte) string { return hex.EncodeToString(b) }
func seed(b byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = b
	}
	return s
}
func bstr(b byte, n int) []byte {
	s := make([]byte, n)
	for i := range s {
		s[i] = b
	}
	return s
}
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func sum(b []byte) []byte { d := sha256.Sum256(b); return d[:] }

var enc = func() cbor.EncMode {
	m, e := cbor.CoreDetEncOptions().EncMode()
	if e != nil {
		panic(e)
	}
	return m
}()
var dec = func() cbor.DecMode {
	m, e := cbor.DecOptions{DefaultMapType: reflect.TypeOf(map[string]any{})}.DecMode()
	if e != nil {
		panic(e)
	}
	return m
}()

func canonical(v any) []byte { return must(enc.Marshal(v)) }
func signBytes(kind, role string, unsigned any) []byte {
	b := append([]byte("zclip/peer/1/"+kind), 0)
	b = append(b, role...)
	b = append(b, 0)
	return append(b, canonical(unsigned)...)
}
func sig(kind, role string, key ed25519.PrivateKey, obj map[string]any) []byte {
	return ed25519.Sign(key, signBytes(kind, role, obj))
}
func withSlots(obj map[string]any, slots map[string][]byte) []byte {
	m := map[string]any{}
	for k, v := range obj {
		m[k] = v
	}
	for k, v := range slots {
		m[k] = v
	}
	return canonical(m)
}
func without(obj map[string]any, slots ...string) map[string]any {
	m := map[string]any{}
	for k, v := range obj {
		m[k] = v
	}
	for _, s := range slots {
		delete(m, s)
	}
	return m
}
func hexify(v any) any {
	switch x := v.(type) {
	case []byte:
		return h(x)
	case []any:
		a := make([]any, len(x))
		for i, e := range x {
			a[i] = hexify(e)
		}
		return a
	case map[string]any:
		m := map[string]any{}
		for k, e := range x {
			m[k] = hexify(e)
		}
		return m
	case map[string]string:
		m := map[string]string{}
		for k, e := range x {
			m[k] = hexifyString(e)
		}
		return m
	default:
		// 反射兜底：捕获 ed25519.PublicKey 等别名字节切片仍当 []byte 处理（hex）。
		rv := reflect.ValueOf(v)
		if rv.Kind() == reflect.Slice && rv.Type().Elem().Kind() == reflect.Uint8 {
			return h(rv.Bytes())
		}
		return v
	}
}

// hexifyString 把字符串按字节 hex 化（供 map[string]string 字段）。字符串是 base64 时解码后再 hex。
func hexifyString(s string) string {
	return h([]byte(s))
}

type schemaFile struct {
	Objects map[string]map[string]map[string]any `json:"objects"`
}

func (sf *schemaFile) fields(name string) map[string]any {
	obj, ok := sf.Objects[name]
	if !ok {
		return nil
	}
	return obj["fields"]
}

func main() {
	schemaPath := os.Args[1]
	raw := must(os.ReadFile(schemaPath))
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		panic(err)
	}
	objsRaw, _ := probe["objects"].(map[string]any)
	sf := &schemaFile{Objects: map[string]map[string]map[string]any{}}
	fieldSpecs := func(objVal any) map[string]any {
		obj, _ := objVal.(map[string]any)
		fm, _ := obj["fields"].(map[string]any)
		out := map[string]any{}
		for k, v := range fm {
			if spec, ok := v.(map[string]any); ok {
				out[k] = spec
			}
		}
		return out
	}
	for name, objVal := range objsRaw {
		sf.Objects[name] = map[string]map[string]any{"fields": fieldSpecs(objVal)}
	}

	const now = uint64(1800001000)
	out := map[string]any{
		"version":        "zclip/peer/1",
		"fixtures":       "固定合成种子（0x01..0x09），不是生产秘密",
		"now":            now,
		"note":           "证书链为对象数组；验签公钥可从证书材料推导；genesis 内嵌 founderCert（根只签 founderCert）；无 sign_payload_hex 例外",
		"minimum_checks": 90,
	}

	// 一组固定合成身份：root=组根，f=创始/来源/批准人，m=普通成员/转达者，t=目标成员。
	fPriv := ed25519.NewKeyFromSeed(seed(1))
	fPub := fPriv.Public().(ed25519.PublicKey)
	mPriv := ed25519.NewKeyFromSeed(seed(2))
	mPub := mPriv.Public().(ed25519.PublicKey)
	tPriv := ed25519.NewKeyFromSeed(seed(8))
	tPub := tPriv.Public().(ed25519.PublicKey)
	rPriv := ed25519.NewKeyFromSeed(seed(9))
	rPub := rPriv.Public().(ed25519.PublicKey)
	fAgrPub := must(curve25519.X25519(seed(4), curve25519.Basepoint))
	mAgrPub := must(curve25519.X25519(seed(5), curve25519.Basepoint))
	tAgr := seed(6)
	tAgrPub := must(curve25519.X25519(tAgr, curve25519.Basepoint))
	fDev, mDev, tDev := sum(fPub), sum(mPub), sum(tPub)

	out["identities"] = hexify(map[string]any{
		"members": map[string]any{
			"founder": map[string]any{"membershipId": bstr(0x10, 16), "signingPublicKey": fPub, "deviceId": fDev},
			"member":  map[string]any{"membershipId": bstr(0x11, 16), "signingPublicKey": mPub, "deviceId": mDev},
			"target":  map[string]any{"membershipId": bstr(0x12, 16), "signingPublicKey": tPub, "deviceId": tDev},
		},
	})

	rootCore := map[string]any{"version": "zclip/peer/1", "rootSigningPublicKey": rPub, "groupEpoch": uint64(0), "createdAt": uint64(1800000000)}
	gid := sum(canonical(rootCore))[:16]
	keyBinding := func(dev, sign, agr, mem []byte) []byte {
		return sum(canonical(map[string]any{"deviceId": dev, "signingPublicKey": sign, "agreementPublicKey": agr, "membershipId": mem, "groupId": gid}))
	}

	// 根私钥只签 founderCert（member-cert/root）；subject 自签。成员/目标证书由 founder 签发。
	founder := map[string]any{"certId": bstr(0x40, 16), "groupId": gid, "membershipId": bstr(0x10, 16),
		"subjectDeviceId": fDev, "subjectSigningKey": fPub, "subjectAgreementKey": fAgrPub,
		"iat": uint64(1800000000), "exp": uint64(1800604800)}
	founderObj := withSlots(founder, map[string][]byte{
		"rootSignature":    sig("member-cert", "root", rPriv, founder),
		"subjectSignature": sig("member-cert", "subject", fPriv, founder)})
	member := map[string]any{"certId": bstr(0x41, 16), "groupId": gid, "membershipId": bstr(0x11, 16),
		"subjectDeviceId": mDev, "subjectSigningKey": mPub, "subjectAgreementKey": mAgrPub,
		"issuerCertId": bstr(0x40, 16), "keyBindingDigest": keyBinding(mDev, mPub, mAgrPub, bstr(0x11, 16)),
		"iat": uint64(1800000100), "exp": uint64(1800604800)}
	memberObj := withSlots(member, map[string][]byte{"signature": sig("member-cert", "issuer", fPriv, member)})
	target := map[string]any{"certId": bstr(0x42, 16), "groupId": gid, "membershipId": bstr(0x12, 16),
		"subjectDeviceId": tDev, "subjectSigningKey": tPub, "subjectAgreementKey": tAgrPub,
		"issuerCertId": bstr(0x40, 16), "keyBindingDigest": keyBinding(tDev, tPub, tAgrPub, bstr(0x12, 16)),
		"iat": uint64(1800000100), "exp": uint64(1800604800)}
	targetObj := withSlots(target, map[string][]byte{"signature": sig("member-cert", "issuer", fPriv, target)})

	var founderMap, memberMap, targetMap map[string]any
	if err := dec.Unmarshal(founderObj, &founderMap); err != nil {
		panic(err)
	}
	if err := dec.Unmarshal(memberObj, &memberMap); err != nil {
		panic(err)
	}
	if err := dec.Unmarshal(targetObj, &targetMap); err != nil {
		panic(err)
	}

	objs := []map[string]any{}
	addObj := func(id, schemaName, kind string, roles []string, slots map[string]string, unsigned map[string]any, sigs map[string][]byte, pubs map[string][]byte, extra map[string]any) {
		slotBytes := map[string][]byte{}
		for role, sg := range sigs {
			if slotName, ok := slots[role]; ok {
				slotBytes[slotName] = sg
			}
		}
		o := map[string]any{
			"id": id, "schema": schemaName, "kind": kind, "roles": roles,
			"signature_slots": slots, "object_hex": h(withSlots(unsigned, slotBytes)),
			"unsigned_hex": h(canonical(unsigned)), "public_keys": map[string]any{},
			"allowed_fields": sf.fields(schemaName),
		}
		sb := map[string]any{}
		for r := range sigs {
			sb[r] = h(signBytes(kind, r, unsigned))
		}
		o["sign_bytes"] = sb
		for r, pub := range pubs {
			o["public_keys"].(map[string]any)[r] = h(pub)
		}
		for k, v := range extra {
			o[k] = v
		}
		objs = append(objs, o)
	}

	// genesis 内嵌 founderCert（根只签 founder）。签名域 membership-genesis/subject = founder subject。
	genesis := map[string]any{"opId": bstr(0x01, 16), "groupId": gid, "membershipId": bstr(0x10, 16),
		"subjectDeviceId": fDev, "subjectSigningKey": fPub, "subjectAgreementKey": fAgrPub,
		"rootCore": rootCore, "founderCert": founderMap, "iat": uint64(1800000000), "exp": uint64(1800604800)}
	addObj("membershipGenesis", "MembershipGenesis", "membership-genesis", []string{"subject"},
		map[string]string{"subject": "subjectSignature"}, genesis,
		map[string][]byte{"subject": sig("membership-genesis", "subject", fPriv, genesis)},
		map[string][]byte{"subject": fPub}, nil)
	genesisDigest := canonDigest(genesis)

	add := map[string]any{"opId": bstr(0x02, 16), "groupId": gid, "membershipId": bstr(0x11, 16),
		"subjectDeviceId": mDev, "subjectSigningKey": mPub, "subjectAgreementKey": mAgrPub,
		"inviterMembershipId": bstr(0x10, 16), "deps": []any{genesisDigest}, "iat": uint64(1800000200), "exp": uint64(1800604800)}
	addObj("membershipAdd", "MembershipAdd", "membership-add", []string{"inviter", "subject"},
		map[string]string{"inviter": "inviterSignature", "subject": "subjectSignature"}, add,
		map[string][]byte{"inviter": sig("membership-add", "inviter", fPriv, add), "subject": sig("membership-add", "subject", mPriv, add)},
		map[string][]byte{"inviter": fPub, "subject": mPub}, nil)
	addDigest := canonDigest(add)

	approval := map[string]any{"opId": bstr(0x0d, 16), "groupId": gid, "targetAddDigest": addDigest,
		"approverMembershipId": bstr(0x10, 16), "deps": []any{addDigest}, "iat": uint64(1800000250), "exp": uint64(1800604800)}
	addObj("membershipApproval", "MembershipApproval", "membership-approval", []string{"approver"},
		map[string]string{"approver": "signature"}, approval,
		map[string][]byte{"approver": sig("membership-approval", "approver", fPriv, approval)},
		map[string][]byte{"approver": fPub}, nil)

	// 内容 AEAD 与封装 AEAD：真实派生、真实密文、真实 AAD，前缀从线上字节读取。
	contentKey, cNonce := bstr(0x0b, 32), bstr(0x0c, 24)
	cAad := canonical(map[string]any{"eventId": bstr(0x14, 16), "originGroupId": gid, "sourceDeviceId": fDev,
		"sourceMembershipId": bstr(0x10, 16), "sourceSeq": uint64(7), "createdAt": uint64(1800000000)})
	aeadC := must(chacha20poly1305.NewX(contentKey))
	body := append(append([]byte{}, cNonce...), aeadC.Seal(nil, cNonce, []byte("hello 剪贴板"), cAad)...)
	ctDigest := sum(body)
	ephSeed := seed(3)
	ephPub := must(curve25519.X25519(ephSeed, curve25519.Basepoint))
	shared := must(curve25519.X25519(ephSeed, tAgrPub))
	info := append([]byte("zclip/peer/1/wrap"), bstr(0x12, 16)...)
	wrapKey := make([]byte, 32)
	must(io.ReadFull(hkdf.New(sha256.New, shared, bstr(0x14, 16), info), wrapKey))
	wNonce := bstr(0x0a, 24)
	aadW := canonical(map[string]any{"eventId": bstr(0x14, 16), "originGroupId": gid, "sourceDeviceId": fDev,
		"sourceMembershipId": bstr(0x10, 16), "targetMembershipId": bstr(0x12, 16), "ciphertextDigest": ctDigest})
	aeadW := must(chacha20poly1305.NewX(wrapKey))
	wrapped := append(append(append([]byte{}, ephPub...), wNonce...), aeadW.Seal(nil, wNonce, contentKey, aadW)...)

	descriptor := map[string]any{"eventId": bstr(0x14, 16), "originGroupId": gid, "sourceDeviceId": fDev,
		"sourceMembershipId": bstr(0x10, 16), "sourceSeq": uint64(7), "targets": []any{bstr(0x12, 16)},
		"signedEventExp": uint64(1800604800), "createdAt": uint64(1800000000),
		"ciphertextDigest": ctDigest, "ciphertextLength": uint64(len(body)),
		"wrappedKeys": []any{map[string]any{"targetMembershipId": bstr(0x12, 16), "wrappedKey": wrapped}}}
	descSig := sig("delivery", "source", fPriv, descriptor)
	addObj("deliveryDescriptor", "DeliveryDescriptor", "delivery", []string{"source"},
		map[string]string{"source": "signature"}, descriptor,
		map[string][]byte{"source": descSig}, map[string][]byte{"source": fPub}, nil)
	descDigest := canonDigest(descriptor)

	// c2 描述：同一组/来源，但目标改为新的目标集（原目标已退出），用于 c1→c2 不继承校验。
	c2Descriptor := map[string]any{}
	for k, v := range descriptor {
		c2Descriptor[k] = v
	}
	c2Descriptor["eventId"] = bstr(0x15, 16)
	c2Descriptor["targets"] = []any{bstr(0x13, 16)}
	c2Descriptor["wrappedKeys"] = []any{map[string]any{"targetMembershipId": bstr(0x13, 16), "wrappedKey": wrapped}}
	addObj("c2Descriptor", "DeliveryDescriptor", "delivery", []string{"source"},
		map[string]string{"source": "signature"}, c2Descriptor,
		map[string][]byte{"source": sig("delivery", "source", fPriv, c2Descriptor)}, map[string][]byte{"source": fPub}, nil)

	receipt := map[string]any{"opId": bstr(0x03, 16), "originGroupId": gid, "sourceDeviceId": fDev,
		"sourceMembershipId": bstr(0x10, 16), "targetDeviceId": tDev, "targetMembershipId": bstr(0x12, 16),
		"eventId": bstr(0x14, 16), "descriptorDigest": descDigest, "ciphertextDigest": ctDigest,
		"phase": "saved", "iat": uint64(1800000300), "exp": uint64(1800604800)}
	addObj("signedReceipt", "SignedReceipt", "receipt", []string{"target"},
		map[string]string{"target": "signature"}, receipt,
		map[string][]byte{"target": sig("receipt", "target", tPriv, receipt)}, map[string][]byte{"target": tPub}, nil)

	expiredReceipt := map[string]any{}
	for k, v := range receipt {
		expiredReceipt[k] = v
	}
	expiredReceipt["opId"] = bstr(0x0e, 16)
	expiredReceipt["exp"] = uint64(1800000000)
	addObj("expiredReceipt", "SignedReceipt", "receipt", []string{"target"},
		map[string]string{"target": "signature"}, expiredReceipt,
		map[string][]byte{"target": sig("receipt", "target", tPriv, expiredReceipt)}, map[string][]byte{"target": tPub}, nil)

	replayReceipt := map[string]any{}
	for k, v := range receipt {
		replayReceipt[k] = v
	}
	replayReceipt["targetMembershipId"] = bstr(0x13, 16)
	addObj("replayReceipt", "SignedReceipt", "receipt", []string{"target"},
		map[string]string{"target": "signature"}, replayReceipt,
		map[string][]byte{"target": sig("receipt", "target", tPriv, replayReceipt)}, map[string][]byte{"target": tPub}, nil)

	cancel := map[string]any{"opId": bstr(0x04, 16), "originGroupId": gid, "eventId": bstr(0x14, 16),
		"descriptorDigest": descDigest, "sourceMembershipId": bstr(0x10, 16), "targetMembershipId": bstr(0x12, 16),
		"reason": "source_cancel", "iat": uint64(1800000400), "exp": uint64(1800604800)}
	cancelSig := sig("cancel", "source", fPriv, cancel)
	addObj("signedCancel", "SignedCancel", "cancel", []string{"source"},
		map[string]string{"source": "signature"}, cancel,
		map[string][]byte{"source": cancelSig}, map[string][]byte{"source": fPub}, nil)

	// 转达：唯一 RelayStatement 签名；外层 ForwardedCancel 不签名。
	origCancel := map[string]any{}
	for k, v := range cancel {
		origCancel[k] = v
	}
	origCancel["signature"] = cancelSig
	statement := map[string]any{"originalCancel": origCancel, "relayerDeviceId": mDev,
		"relayIat": uint64(1800000450), "relayExp": uint64(1800000750)}
	relaySig := sig("cancel-relay", "relayer", mPriv, statement)
	statementObj := withSlots(statement, map[string][]byte{"relaySignature": relaySig})
	var stMap map[string]any
	if err := dec.Unmarshal(statementObj, &stMap); err != nil {
		panic(err)
	}
	origBundle := map[string]any{"rootCore": rootCore, "chain": []any{memberMap, founderMap}}
	relayBundle := map[string]any{"rootCore": rootCore, "chain": []any{memberMap, founderMap}}
	forwarded := map[string]any{"statement": stMap, "originalSignerCertBundle": origBundle, "relayerCertBundle": relayBundle}
	fwdObj := canonical(forwarded)
	objs = append(objs, map[string]any{"id": "forwardedCancel", "schema": "ForwardedCancel", "kind": "cancel-relay",
		"roles": []string{}, "signature_slots": map[string]string{},
		"object_hex": h(fwdObj), "unsigned_hex": h(fwdObj),
		"sign_bytes":  map[string]any{"relayer": h(signBytes("cancel-relay", "relayer", without(stMap, "relaySignature")))},
		"public_keys": map[string]any{"relayer": h(mPub)},
		"nested_path": "statement", "nested_signature_slot": "relaySignature", "nested_kind": "cancel-relay", "nested_role": "relayer",
		"original_nested_path": "statement.originalCancel", "original_kind": "cancel", "original_role": "source", "original_public_key": h(fPub),
		"allowed_fields": sf.fields("ForwardedCancel")})

	sourceBundle := map[string]any{"rootCore": rootCore, "chain": []any{founderMap}}
	targetBundle := map[string]any{"rootCore": rootCore, "chain": []any{targetMap, founderMap}}
	reqBody := map[string]any{"groupId": gid, "targetMembershipId": bstr(0x12, 16), "descriptor": descriptor,
		"descriptorSignature": descSig, "sourceCertBundle": sourceBundle, "targetCertBundle": targetBundle}
	envelope := map[string]any{"protocol": "zclip/peer/1", "op": "route.query", "requestId": bstr(0x05, 16),
		"iat": uint64(1800000500), "exp": uint64(1800000800), "nonce": bstr(0x06, 16), "sessionId": bstr(0x07, 16),
		"certBundle": sourceBundle, "body": reqBody}
	addObj("routeQueryRequest", "SignedRequest", "op", []string{"device"},
		map[string]string{"device": "signature"}, envelope,
		map[string][]byte{"device": sig("op", "device", fPriv, envelope)}, map[string][]byte{"device": fPub},
		map[string]any{"descriptor_sign_bytes": h(signBytes("delivery", "source", descriptor)),
			"descriptor_signature": h(descSig), "descriptor_public_key": h(fPub)})

	out["protocol"] = objs
	out["cert_bundle"] = hexify(map[string]any{
		"rootCore": rootCore,
		"chain":    []any{memberMap, founderMap},
		"proofs": map[string]any{"add": without(add, "inviterSignature", "subjectSignature"),
			"approvals":           []any{without(approval, "signature")},
			"approverCertBundles": []any{map[string]any{"rootCore": rootCore, "chain": []any{founderMap}}},
			"depsTranscript":      []any{without(genesis, "signature")}},
	})
	out["routing"] = hexify(map[string]any{"source": sourceBundle, "target": targetBundle})

	out["x25519_wrap"] = []any{map[string]any{"id": "wrap-content-key", "ephemeral_public_hex": h(ephPub),
		"target_seed_hex": h(tAgr), "target_public_hex": h(tAgrPub), "shared_hex": h(shared),
		"hkdf_salt_hex": h(bstr(0x14, 16)), "hkdf_info_hex": h(info), "wrap_key_hex": h(wrapKey),
		"nonce_hex": h(wNonce), "plaintext_hex": h(contentKey), "aad_hex": h(aadW), "ciphertext_hex": h(wrapped),
		"aad_fields": hexify(map[string]any{"eventId": bstr(0x14, 16), "originGroupId": gid, "sourceDeviceId": fDev,
			"sourceMembershipId": bstr(0x10, 16), "targetMembershipId": bstr(0x12, 16), "ciphertextDigest": ctDigest})}}
	out["content_aead"] = []any{map[string]any{"id": "content", "key_hex": h(contentKey), "nonce_hex": h(cNonce),
		"plaintext_utf8": "hello 剪贴板", "plaintext_hex": h([]byte("hello 剪贴板")), "aad_hex": h(cAad),
		"ciphertext_hex": h(body), "body_len": uint64(len(body)), "ciphertext_len": uint64(len(body) - 24),
		"aad_fields": hexify(map[string]any{"eventId": bstr(0x14, 16), "originGroupId": gid,
			"sourceDeviceId": fDev, "sourceMembershipId": bstr(0x10, 16), "sourceSeq": uint64(7), "createdAt": uint64(1800000000)})}}

	cborCases := []map[string]any{
		{"id": "map-order", "value": map[string]any{"b": 1, "a": 2}},
		{"id": "unicode", "value": map[string]any{"name": "ZClip 剪贴板"}},
		{"id": "null", "value": map[string]any{"x": nil}},
		{"id": "bytes", "value": map[string]any{"d": []byte{0, 1, 2}}},
		{"id": "ints", "value": map[string]any{"i": 0, "j": 23, "k": 24, "l": 255, "m": 256, "n": 65535, "o": int64(9223372036854775807), "p": -1, "q": -24, "r": -25}},
		{"id": "array-unicode", "value": []any{"ZClip 剪贴板"}},
		{"id": "array-null", "value": []any{nil}},
		{"id": "array-ints", "value": []any{0, 23, 24, 255, 256, 65535, int64(9223372036854775807), -1, -24, -25}},
		{"id": "array-empty", "value": []any{}},
		{"id": "map-empty", "value": map[string]any{}},
		{"id": "bytes-empty", "value": map[string]any{"z": []byte{}}},
		{"id": "array-nested-empty", "value": []any{[]any{}, []any{1}}},
	}
	cborOut := []any{}
	for _, c := range cborCases {
		cborOut = append(cborOut, map[string]any{"id": c["id"], "canonical_hex": h(canonical(c["value"]))})
	}
	out["cbor"] = cborOut

	ff16, ff32 := h(bstr(0xff, 16)), h(bstr(0xff, 32))
	out["negative"] = []any{
		map[string]any{"id": "duplicate-key", "kind": "cbor", "hex": "a2616101616102", "expected_reject": true},
		map[string]any{"id": "non-canonical-int", "kind": "cbor", "hex": "a161691800", "expected_reject": true},
		map[string]any{"id": "indefinite-array", "kind": "cbor", "hex": "9fff", "expected_reject": true},
		map[string]any{"id": "trailing-bytes", "kind": "cbor", "hex": "a0a0", "expected_reject": true},
		map[string]any{"id": "unknown-field-renamed", "kind": "schema", "schema": "SignedReceipt", "value": map[string]any{"notAProtocolField": 1}, "expected_reject": true},
		map[string]any{"id": "unknown-field-other-name", "kind": "schema", "schema": "SignedReceipt", "value": map[string]any{"anotherUnknownKey": 1}, "expected_reject": true},
		map[string]any{"id": "missing-required", "kind": "schema", "schema": "SignedReceipt", "value": map[string]any{}, "expected_reject": true},
		map[string]any{"id": "uint64-max-encoded", "kind": "domain", "hex": "1bffffffffffffffff", "expected_reject": true},
		map[string]any{"id": "negative-int", "kind": "domain", "hex": "20", "expected_reject": true},
		map[string]any{"id": "wrong-signature-length", "kind": "schema_mutation", "object": "signedReceipt", "field": "signature", "bad_hex": h(bstr(0x00, 63)), "expected_reject": true},
		map[string]any{"id": "unknown-field-in-real-object", "kind": "schema_mutation", "object": "signedReceipt", "field": "extraField", "bad_hex": h([]byte{1}), "expected_reject": true},
		map[string]any{"id": "bundle-empty-chain", "kind": "bundle", "chain": []any{}, "expected_reject": true},
	}

	out["scenarios"] = []any{
		map[string]any{"id": "receipt-binding-ok", "kind": "binding", "object": "signedReceipt", "descriptor": "deliveryDescriptor", "expected": true},
		map[string]any{"id": "receipt-wrong-origin", "kind": "field_mutation", "object": "signedReceipt", "field": "originGroupId", "bad_hex": ff16, "expected": false},
		map[string]any{"id": "receipt-wrong-source", "kind": "field_mutation", "object": "signedReceipt", "field": "sourceMembershipId", "bad_hex": ff16, "expected": false},
		map[string]any{"id": "receipt-wrong-target", "kind": "field_mutation", "object": "signedReceipt", "field": "targetMembershipId", "bad_hex": ff16, "expected": false},
		map[string]any{"id": "receipt-wrong-ciphertext-digest", "kind": "field_mutation", "object": "signedReceipt", "field": "ciphertextDigest", "bad_hex": ff32, "expected": false},
		map[string]any{"id": "receipt-wrong-descriptor-digest", "kind": "field_mutation", "object": "signedReceipt", "field": "descriptorDigest", "bad_hex": ff32, "expected": false},
		map[string]any{"id": "c1-c2-no-inherit", "kind": "c2_binding", "object": "signedReceipt", "c2": "c2Descriptor", "targetMemberships": []any{h(bstr(0x12, 16)), h(bstr(0x13, 16))}, "expected": false},
		map[string]any{"id": "tampered-embedded-signature", "kind": "field_mutation", "object": "signedReceipt", "field": "signature", "bad_hex": h(flipLast(sig("receipt", "target", tPriv, receipt))), "expected": false},
		map[string]any{"id": "legal-target-wrong-descriptor-digest", "kind": "resigned_wrong_digest", "object": "signedReceipt", "targetMembershipId": "bad", "expected": false},
		map[string]any{"id": "tampered-original-cancel", "kind": "nested_flip", "object": "forwardedCancel", "path": "statement.originalCancel.signature", "expected": false},
		map[string]any{"id": "tampered-relay-signature", "kind": "nested_flip", "object": "forwardedCancel", "path": "statement.relaySignature", "expected": false},
		map[string]any{"id": "cancel-scope-expansion", "kind": "field_mutation", "object": "signedCancel", "field": "targetMembershipId", "bad_hex": ff16, "expected": false},
		map[string]any{"id": "expired-receipt", "kind": "expiry", "object": "expiredReceipt", "now": now, "expected": false},
		map[string]any{"id": "replay-conflict", "kind": "idempotency", "object": "signedReceipt", "duplicate": "replayReceipt", "expected": true},
		map[string]any{"id": "receipt-target-device-id", "kind": "device_binding", "object": "signedReceipt", "field": "targetDeviceId", "public_key_role": "target", "expected": true},
		map[string]any{"id": "relayer-device-id", "kind": "device_binding", "object": "forwardedCancel", "path": "statement.relayerDeviceId", "public_key_role": "relayer", "expected": true},
	}

	b := must(json.MarshalIndent(out, "", "  "))
	fmt.Println(string(b))
}

// canonDigest 返回对象规范编码的 SHA-256 摘要（16 字节截断）。
func canonDigest(obj map[string]any) []byte { return sum(canonical(obj))[:16] }
func flipLast(b []byte) []byte              { c := append([]byte{}, b...); c[len(c)-1] ^= 1; return c }
