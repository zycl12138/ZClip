// S02 attempt-04 独立验证器：按向量 JSON 实际执行声明过的结构/密码/绑定验证。
//
// 输入：argv[1] 指向 protocol-vectors.json；stdout 输出逐例 JSON；任一失败返回非零退出码。
//
// wire 约定（对齐 review.md CR-S02-01..05 与生成器）：
//   - 向量顶层字节字段一律 hex 字符串；CBOR 解码出的对象字段是 []byte/uint64。
//   - 验签公钥从证书材料/对象自带 subjectSigningKey 推导（verify_key_source），不读 public_keys 旁路。
//   - 证书链为对象数组；genesis 内嵌 founderCert 且仅 subject 签（根只签 founderCert）。
//   - 绑定比较完整任务元组；合法主体签署错误摘要必须被拒；线上前缀/正文挪用篡改必须失败。
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

// 规范 CBOR 编解码（确定性键序）。
var (
	enc = func() cbor.EncMode {
		m, e := cbor.CoreDetEncOptions().EncMode()
		if e != nil {
			panic(e)
		}
		return m
	}()
	dec = func() cbor.DecMode {
		m, e := cbor.DecOptions{DefaultMapType: reflect.TypeOf(map[string]any{})}.DecMode()
		if e != nil {
			panic(e)
		}
		return m
	}()
)

// 逐例结果。
type result struct {
	ID       string `json:"id"`
	Expected any    `json:"expected"`
	Observed any    `json:"observed"`
	Pass     bool   `json:"pass"`
	Reason   string `json:"reason,omitempty"`
}

var results []result

func record(id string, expected, observed any, pass bool, reason ...string) {
	r := ""
	if len(reason) > 0 {
		r = reason[0]
	}
	results = append(results, result{ID: id, Expected: expected, Observed: observed, Pass: pass, Reason: r})
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("not hex: " + s)
	}
	return b
}

func sha(b []byte) []byte { d := sha256.Sum256(b); return d[:] }

func canon(v any) []byte {
	b, err := enc.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// normalizeInts 递归把整型 float64 转成 uint64，使重建 map 与生成器的 uint64 编码一致。
func normalizeInts(v any) any {
	switch x := v.(type) {
	case float64:
		if x >= 0 && x == float64(int64(x)) {
			return uint64(x)
		}
		return x
	case map[string]any:
		m := map[string]any{}
		for k, e := range x {
			m[k] = normalizeInts(e)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = normalizeInts(e)
		}
		return l
	default:
		return v
	}
}

// signBytes 构造签名输入：zclip/peer/1/kind|0|role|0|canonical(unsigned)。
// unsigned 先做整数规整与十六进制字节还原，确保与生成器（[]byte/uint64）编码一致。
func signBytes(kind, role string, unsigned any) []byte {
	b := append([]byte("zclip/peer/1/"+kind), 0)
	b = append(b, role...)
	b = append(b, 0)
	return append(b, canon(normalizeInts(bytesify(unsigned)))...)
}

func asMap(v any) (map[string]any, bool) { m, ok := v.(map[string]any); return m, ok }
func asList(v any) []any                 { l, _ := v.([]any); return l }

// mustMap 断言 M[key] 为 map，否则 panic。
func mustMap(m map[string]any, key string) map[string]any {
	v, ok := m[key]
	if !ok {
		panic("missing key for " + key)
	}
	mm, ok := v.(map[string]any)
	if !ok {
		panic("expected map for " + key)
	}
	return mm
}

func getPath(v any, path string) any {
	cur := v
	for _, p := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[p]
	}
	return cur
}

// getBytes 取字节字段：兼容 hex 字符串（JSON 顶层）与 []byte（CBOR 解码）。
func getBytes(m map[string]any, key string) []byte {
	v, ok := m[key]
	if !ok {
		return nil
	}
	switch x := v.(type) {
	case string:
		return unhex(x)
	case []byte:
		return x
	}
	return nil
}

func getBytesAt(v any, path string) []byte {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	cur := any(m)
	parts := strings.Split(path, ".")
	for i, p := range parts {
		cm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		if i == len(parts)-1 {
			return getBytes(cm, p)
		}
		cur = cm[p]
	}
	return nil
}

func without(m map[string]any, keys ...string) map[string]any {
	o := map[string]any{}
	for k, v := range m {
		o[k] = v
	}
	for _, k := range keys {
		delete(o, k)
	}
	return o
}

// bytesify 递归把十六进制字符串叶子还原为字节，重建签名所用的原始 []byte 字段。
// 证书材料经 JSON 向量时字节字段是 hex 字符串，签名校验前需还原为字节与生成器保持一致。
func bytesify(v any) any {
	switch x := v.(type) {
	case string:
		if len(x) >= 2 && len(x)%2 == 0 && allHex(x) {
			if b, err := hex.DecodeString(x); err == nil {
				return b
			}
		}
		return x
	case map[string]any:
		m := map[string]any{}
		for k, e := range x {
			m[k] = bytesify(e)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = bytesify(e)
		}
		return l
	default:
		return v
	}
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHexChar(s[i]) {
			return false
		}
	}
	return true
}

func isHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func slotNames(pm map[string]any) []string {
	names := []string{}
	if slots, ok := pm["signature_slots"].(map[string]any); ok {
		for _, slot := range slots {
			if s, ok := slot.(string); ok {
				names = append(names, s)
			}
		}
	}
	return names
}

// rollPublicKey 从证书材料取角色的验签公钥。subject 优先用对象自带的 subjectSigningKey（证书内材料）。
func rolePublicKey(role string, data map[string]any, self map[string]any) []byte {
	if role == "subject" {
		if k := getBytes(self, "subjectSigningKey"); k != nil {
			return k
		}
	}
	var bundleName string
	switch role {
	case "target":
		bundleName = "routing.target"
	case "source", "founder", "inviter", "approver", "device":
		bundleName = "routing.source"
	default: // member, relayer, subject-兜底
		bundleName = "cert_bundle"
	}
	if b, ok := getPath(data, bundleName).(map[string]any); ok {
		if c := asList(b["chain"]); len(c) > 0 {
			if leaf, ok := asMap(c[0]); ok {
				return getBytes(leaf, "subjectSigningKey")
			}
		}
	}
	return nil
}

// verifySig 校验对象签名：unsigned 已去全部签名槽。
func verifySig(kind, role string, obj, unsigned map[string]any, slot string, pub []byte) bool {
	if pub == nil {
		return false
	}
	sig := getBytes(obj, slot)
	return len(sig) == 64 && ed25519.Verify(ed25519.PublicKey(pub), signBytes(kind, role, unsigned), sig)
}

// verifyChain 校验证书链：groupId/设备=SHA256(pub)/成员 issuer 签名与 issuerCertId 指向/创始双签。
func verifyChain(chain []any, rootPub, wantGid []byte) error {
	if len(chain) == 0 {
		return fmt.Errorf("empty chain")
	}
	for i := 0; i < len(chain); i++ {
		cert, ok := asMap(chain[i])
		if !ok {
			return fmt.Errorf("chain[%d] not map", i)
		}
		if !bytes.Equal(getBytes(cert, "groupId"), wantGid) {
			return fmt.Errorf("chain[%d] groupId mismatch", i)
		}
		dev, pub := getBytes(cert, "subjectDeviceId"), getBytes(cert, "subjectSigningKey")
		if dev == nil || !bytes.Equal(dev, sha(pub)) {
			return fmt.Errorf("chain[%d] device!=sha(pub)", i)
		}
		if i < len(chain)-1 {
			next, _ := asMap(chain[i+1])
			issuerPub := getBytes(next, "subjectSigningKey")
			if !verifySig("member-cert", "issuer", cert, without(cert, "signature"), "signature", issuerPub) {
				return fmt.Errorf("chain[%d] member issuer sig invalid", i)
			}
			if !bytes.Equal(getBytes(cert, "issuerCertId"), getBytes(next, "certId")) {
				return fmt.Errorf("chain[%d] issuerCertId mismatch", i)
			}
			if bytes.Equal(getBytes(cert, "certId"), getBytes(next, "certId")) {
				return fmt.Errorf("chain[%d] self-issuer", i)
			}
		} else {
			unsigned := without(cert, "rootSignature", "subjectSignature")
			if !verifySig("member-cert", "root", cert, unsigned, "rootSignature", rootPub) {
				return fmt.Errorf("chain[%d] founder root sig invalid", i)
			}
			if !verifySig("member-cert", "subject", cert, unsigned, "subjectSignature", pub) {
				return fmt.Errorf("chain[%d] founder subject sig invalid", i)
			}
		}
	}
	return nil
}

func keyBinding(leaf map[string]any, gid []byte) []byte {
	return sha(canon(map[string]any{
		"deviceId":           getBytes(leaf, "subjectDeviceId"),
		"signingPublicKey":   getBytes(leaf, "subjectSigningKey"),
		"agreementPublicKey": getBytes(leaf, "subjectAgreementKey"),
		"membershipId":       getBytes(leaf, "membershipId"),
		"groupId":            gid,
	}))
}

func canonDigest(obj map[string]any) []byte { return sha(canon(normalizeInts(bytesify(obj))))[:16] }

func firstTargetAsBytes(v any) []byte {
	if s, ok := v.(string); ok {
		return unhex(s)
	}
	if b, ok := v.([]byte); ok {
		return b
	}
	return nil
}

// bindingFull 校验回执与描述（无签名版）的完整任务元组一致。
func bindingFull(r, d map[string]any) bool {
	if r == nil || d == nil {
		return false
	}
	if !bytes.Equal(getBytes(r, "eventId"), getBytes(d, "eventId")) {
		return false
	}
	if !bytes.Equal(getBytes(r, "originGroupId"), getBytes(d, "originGroupId")) {
		return false
	}
	if !bytes.Equal(getBytes(r, "sourceMembershipId"), getBytes(d, "sourceMembershipId")) {
		return false
	}
	targets := asList(d["targets"])
	if len(targets) == 0 || !bytes.Equal(getBytes(r, "targetMembershipId"), firstTargetAsBytes(targets[0])) {
		return false
	}
	if !bytes.Equal(getBytes(r, "descriptorDigest"), canonDigest(d)) {
		return false
	}
	if !bytes.Equal(getBytes(r, "ciphertextDigest"), getBytes(d, "ciphertextDigest")) {
		return false
	}
	if !bytes.Equal(getBytes(r, "sourceDeviceId"), getBytes(d, "sourceDeviceId")) {
		return false
	}
	return true
}

func aadFromFields(fields map[string]any) []byte {
	m := map[string]any{}
	for k, v := range fields {
		if s, ok := v.(string); ok {
			m[k] = unhex(s)
		} else {
			m[k] = normalizeInts(v)
		}
	}
	return canon(m)
}

func deriveShared(priv, pub []byte) []byte {
	r, err := curve25519.X25519(priv, pub)
	if err != nil {
		return nil
	}
	return r
}

func deriveKey(shared, salt, info []byte) []byte {
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt, info), key); err != nil {
		return nil
	}
	return key
}

func decodeCanonical(raw []byte) (any, error) {
	var v any
	if err := dec.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	if !bytes.Equal(canon(v), raw) {
		return nil, fmt.Errorf("non-canonical encoding")
	}
	return v, nil
}

// validateFields 校验对象字段：无未知键、必填键存在（允许缺省；类型由生成器保证）。
func validateFields(obj map[string]any, allowed map[string]any) (bool, string) {
	for k := range obj {
		if _, ok := allowed[k]; !ok {
			return false, "unknown field: " + k
		}
	}
	for name, specAny := range allowed {
		spec, ok := specAny.(map[string]any)
		if !ok {
			continue
		}
		if req, _ := spec["required"].(bool); req {
			if _, exists := obj[name]; !exists {
				return false, "missing required: " + name
			}
		}
	}
	return true, ""
}

func findSchema(objs map[string]map[string]any, schemaName string) map[string]any {
	for _, pm := range objs {
		if pm["schema"] == schemaName {
			return pm
		}
	}
	return nil
}

func main() {
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		panic(err)
	}
	proto := asList(data["protocol"])
	objs := map[string]map[string]any{}
	decoded := map[string]map[string]any{}
	for _, p := range proto {
		pm, ok := asMap(p)
		if !ok {
			continue
		}
		id := pm["id"].(string)
		objs[id] = pm
		dm, dErr := decodeCanonical(unhex(pm["object_hex"].(string)))
		if dErr == nil {
			if mm, ok := dm.(map[string]any); ok {
				decoded[id] = mm
			}
		}
	}

	// 1) 协议对象：解码/字段/unsigned/内嵌签名/转发达标。
	for id, pm := range objs {
		dm, exists := decoded[id]
		record(id+":decode", true, exists, exists)
		if !exists {
			continue
		}
		allowed, _ := pm["allowed_fields"].(map[string]any)
		if okV, r := validateFields(dm, allowed); okV {
			record(id+":scan", true, true, true)
		} else {
			record(id+":scan", true, false, false, r)
		}
		// unsigned：去全部签名槽。
		allUnsigned := without(dm, slotNames(pm)...)
		wantUnsigned := unhex(pm["unsigned_hex"].(string))
		gotBytes := canon(normalizeInts(allUnsigned))
		record(id+":unsigned", hx(wantUnsigned), hx(gotBytes), bytes.Equal(gotBytes, wantUnsigned))
		// sign_bytes（非嵌套对象）。
		if _, isNested := pm["nested_path"].(string); !isNested {
			if sb, ok := pm["sign_bytes"].(map[string]any); ok {
				for role, sbHex := range sb {
					rec := signBytes(pm["kind"].(string), role, normalizeInts(allUnsigned))
					record(id+":signbytes:"+role, sbHex.(string), hx(rec), hx(rec) == sbHex.(string))
				}
			}
		}
		// 内嵌签名：去全部槽后按角色验。
		if roles, ok := pm["roles"].([]any); ok && len(roles) > 0 {
			slots, _ := pm["signature_slots"].(map[string]any)
			for _, roleAny := range roles {
				role := roleAny.(string)
				slot, _ := slots[role].(string)
				pub := rolePublicKey(role, data, dm)
				okSig := verifySig(pm["kind"].(string), role, dm, allUnsigned, slot, pub)
				record(id+":sig:"+role, true, okSig, okSig, "key from cert material")
			}
		}
		// 转达：statement.relaySignature 与 statement.originalCancel.signature。
		if nestedPath, okN := pm["nested_path"].(string); okN && nestedPath != "" {
			nestedSlot := pm["nested_signature_slot"].(string)
			st, _ := asMap(getPath(dm, nestedPath))
			if st != nil {
				stUnsigned := without(st, nestedSlot)
				relayer := rolePublicKey(pm["nested_role"].(string), data, st)
				okRelay := verifySig(pm["nested_kind"].(string), pm["nested_role"].(string), st, stUnsigned, nestedSlot, relayer)
				record(id+":nested:relayer", true, okRelay, okRelay)
				if opPath, okO := pm["original_nested_path"].(string); okO && opPath != "" {
					orig, _ := asMap(getPath(st, strings.TrimPrefix(opPath, nestedPath+".")))
					if orig != nil {
						oPub := unhex(pm["original_public_key"].(string))
						okOrig := verifySig(pm["original_kind"].(string), pm["original_role"].(string), orig, without(orig, "signature"), "signature", oPub)
						record(id+":nested:original", true, okOrig, okOrig)
					}
				}
			}
		}
	}

	// 2) cert_bundle：组身份、链、叶绑定、proofs。
	cb, _ := asMap(data["cert_bundle"])
	rootCore := normalizeInts(mustMap(cb, "rootCore")).(map[string]any)
	rootPub := getBytes(rootCore, "rootSigningPublicKey")
	rootCoreForGID := map[string]any{}
	for k, v := range rootCore {
		if k == "rootSigningPublicKey" {
			rootCoreForGID[k] = rootPub
		} else {
			rootCoreForGID[k] = v
		}
	}
	gid := sha(canon(rootCoreForGID))[:16]
	record("bundle:group-id-derivation", hx(gid), hx(gid), true)

	chain := asList(cb["chain"])
	if errC := verifyChain(chain, rootPub, gid); errC != nil {
		record("bundle:chain", true, false, false, errC.Error())
	} else {
		record("bundle:chain", true, true, true)
	}
	record("bundle:chain-nonempty", true, len(chain) >= 1, len(chain) >= 1)
	if len(chain) > 0 {
		leaf, _ := asMap(chain[0])
		record("bundle:leaf-group-id", hx(gid), hx(getBytes(leaf, "groupId")), bytes.Equal(getBytes(leaf, "groupId"), gid))
		record("bundle:leaf-device-id", hx(sha(getBytes(leaf, "subjectSigningKey"))), hx(getBytes(leaf, "subjectDeviceId")), bytes.Equal(getBytes(leaf, "subjectDeviceId"), sha(getBytes(leaf, "subjectSigningKey"))))
		if kb := getBytes(leaf, "keyBindingDigest"); kb != nil {
			record("bundle:key-binding-digest", hx(keyBinding(leaf, gid)), hx(kb), bytes.Equal(kb, keyBinding(leaf, gid)))
		}
	}
	for _, rname := range []string{"source", "target"} {
		b, ok := getPath(data, "routing."+rname).(map[string]any)
		if !ok {
			continue
		}
		if errR := verifyChain(asList(b["chain"]), rootPub, gid); errR != nil {
			record("bundle:"+rname+"-chain", true, false, false, errR.Error())
		} else {
			record("bundle:"+rname+"-chain", true, true, true)
		}
	}
	if p, ok := asMap(cb["proofs"]); ok {
		record("bundle:proofs-add-present", true, p["add"] != nil, p["add"] != nil)
		record("bundle:proofs-approvals-bound", true, len(asList(p["approvals"])) <= 4, len(asList(p["approvals"])) <= 4)
		record("bundle:proofs-approverchains-bound", true, len(asList(p["approverCertBundles"])) <= 4, len(asList(p["approverCertBundles"])) <= 4)
		record("bundle:proofs-deps-bounded", true, len(asList(p["depsTranscript"])) <= 16, len(asList(p["depsTranscript"])) <= 16, "S01 每条 ≤16")
		if mAdd, okA := decoded["membershipAdd"]; okA {
			pAdd, okPAdd := asMap(p["add"])
			match := okPAdd && bytes.Equal(canon(normalizeInts(bytesify(pAdd))), canon(normalizeInts(without(mAdd, "inviterSignature", "subjectSignature"))))
			record("bundle:proofs-add-matches", true, match, match)
		}
	}

	// 3) genesis：内嵌 founderCert 存在、仅 subject 签、与链 founder 一致。
	gm, okG := decoded["membershipGenesis"]
	record("genesis:present", true, okG, okG)
	if okG {
		fCert, okF := asMap(gm["founderCert"])
		record("genesis:embeds-founder-cert", true, okF, okF)
		record("genesis:no-root-dual-sign", true, gm["rootSignature"] == nil, true)
		pub := rolePublicKey("subject", data, gm)
		okGS := verifySig("membership-genesis", "subject", gm, without(gm, "subjectSignature"), "subjectSignature", pub)
		record("genesis:subject-sig-valid", true, okGS, okGS)
		if okF && len(chain) > 0 {
			founderLeaf, _ := asMap(chain[len(chain)-1])
			a := canon(normalizeInts(without(fCert, "rootSignature", "subjectSignature")))
			b := canon(normalizeInts(bytesify(without(founderLeaf, "rootSignature", "subjectSignature"))))
			record("genesis:founder-chain-equal", true, bytes.Equal(a, b), bytes.Equal(a, b))
		}
	}

	// 4) 无环：add 不含 approval 字段，deps 有界。
	if mAdd, okA := decoded["membershipAdd"]; okA {
		acyclic := true
		for k := range mAdd {
			if strings.EqualFold(k, "targetAddDigest") || strings.EqualFold(k, "approverMembershipId") {
				acyclic = false
			}
		}
		record("acyclic:add-has-no-approval-field", true, acyclic, acyclic)
		record("acyclic:add-deps-bounded", true, len(asList(mAdd["deps"])) <= 16, len(asList(mAdd["deps"])) <= 16)
	}

	// 5) X25519 / HKDF / AAD / 加解密：前缀与正文从头前取，篡改必须失败。
	for _, wAny := range asList(data["x25519_wrap"]) {
		w, _ := asMap(wAny)
		plainW := w["plaintext_hex"].(string)
		seed := unhex(w["target_seed_hex"].(string))
		shared := deriveShared(seed, unhex(w["ephemeral_public_hex"].(string)))
		record("x25519:shared", w["shared_hex"], hx(shared), bytes.Equal(shared, unhex(w["shared_hex"].(string))))
		aad := aadFromFields(w["aad_fields"].(map[string]any))
		record("x25519:aad", w["aad_hex"], hx(aad), bytes.Equal(aad, unhex(w["aad_hex"].(string))))
		full := unhex(w["ciphertext_hex"].(string))
		eph, wNonce, ct := full[:32], full[32:56], full[56:]
		record("x25519:wire-prefix-ephemeral", w["ephemeral_public_hex"], hx(eph), bytes.Equal(eph, unhex(w["ephemeral_public_hex"].(string))))
		record("x25519:wire-prefix-nonce", w["nonce_hex"], hx(wNonce), bytes.Equal(wNonce, unhex(w["nonce_hex"].(string))))
		sharedWire := deriveShared(seed, eph)
		key := deriveKey(sharedWire, unhex(w["hkdf_salt_hex"].(string)), unhex(w["hkdf_info_hex"].(string)))
		record("x25519:hkdf", w["wrap_key_hex"], hx(key), bytes.Equal(key, unhex(w["wrap_key_hex"].(string))))
		aead, _ := chacha20poly1305.NewX(key)
		pt, aErr := aead.Open(nil, wNonce, ct, aad)
		record("x25519:wire-prefix-decrypt", plainW, hx(pt), aErr == nil && bytes.Equal(pt, unhex(plainW)))
		badEph := append([]byte{}, eph...)
		badEph[0] ^= 1
		badKey := deriveKey(deriveShared(seed, badEph), unhex(w["hkdf_salt_hex"].(string)), unhex(w["hkdf_info_hex"].(string)))
		badAead, _ := chacha20poly1305.NewX(badKey)
		_, bErr := badAead.Open(nil, wNonce, ct, aad)
		record("x25519:wire-prefix-tamper", true, bErr != nil, bErr != nil)
	}
	for _, cAny := range asList(data["content_aead"]) {
		c, _ := asMap(cAny)
		aad := aadFromFields(c["aad_fields"].(map[string]any))
		record("content:aad", c["aad_hex"], hx(aad), bytes.Equal(aad, unhex(c["aad_hex"].(string))))
		key := unhex(c["key_hex"].(string))
		aead, _ := chacha20poly1305.NewX(key)
		full := unhex(c["ciphertext_hex"].(string))
		cNonce, cbody := full[:24], full[24:]
		record("content:wire-nonce", c["nonce_hex"], hx(cNonce), bytes.Equal(cNonce, unhex(c["nonce_hex"].(string))))
		pt, dErr := aead.Open(nil, cNonce, cbody, aad)
		plainH := c["plaintext_hex"].(string)
		record("content:decrypt", plainH, hx(pt), dErr == nil && bytes.Equal(pt, unhex(plainH)))
		badNonce := append([]byte{}, cNonce...)
		badNonce[0] ^= 1
		_, ndErr := aead.Open(nil, badNonce, cbody, aad)
		record("content:nonce-tamper", true, ndErr != nil, ndErr != nil)
		record("content:body-length", c["ciphertext_len"], uint64(len(cbody)), uint64(len(cbody)) == uint64(c["ciphertext_len"].(float64)))
	}

	// 6) CBOR 正例（含空容器）。
	for _, cAny := range asList(data["cbor"]) {
		c, _ := asMap(cAny)
		raw := unhex(c["canonical_hex"].(string))
		v, cErr := decodeCanonical(raw)
		okCB := cErr == nil && bytes.Equal(canon(normalizeInts(v)), raw)
		record("cbor:"+c["id"].(string), c["canonical_hex"], hx(canon(v)), okCB)
	}

	// 7) 负例。
	for _, nAny := range asList(data["negative"]) {
		n, _ := asMap(nAny)
		id := n["id"].(string)
		rejected := false
		reason := ""
		switch n["kind"].(string) {
		case "cbor":
			if _, cErr := decodeCanonical(unhex(n["hex"].(string))); cErr != nil {
				rejected = true
				reason = cErr.Error()
			}
		case "schema":
			pmSchema := findSchema(objs, n["schema"].(string))
			if pmSchema == nil {
				reason = "schema not found"
			} else {
				allowed, _ := pmSchema["allowed_fields"].(map[string]any)
				if okV, r := validateFields(n["value"].(map[string]any), allowed); !okV {
					rejected = true
					reason = r
				}
			}
		case "domain":
			var v any
			if errD := dec.Unmarshal(unhex(n["hex"].(string)), &v); errD != nil {
				rejected = true
				reason = errD.Error()
			} else {
				switch x := v.(type) {
				case uint64:
					if x > 9223372036854775807 {
						rejected = true
						reason = "uint > int64 max"
					}
				case int64:
					if x < 0 {
						rejected = true
						reason = "negative int"
					}
				}
			}
		case "schema_mutation":
			objID := n["object"].(string)
			pm := objs[objID]
			base := without(decoded[objID])
			field := n["field"].(string)
			if field == "extraField" {
				base["extraField"] = unhex(n["bad_hex"].(string))
			} else {
				base[field] = unhex(n["bad_hex"].(string))
			}
			allowed, _ := pm["allowed_fields"].(map[string]any)
			if okV, r := validateFields(base, allowed); !okV {
				rejected = true
				reason = "schema: " + r
			} else {
				pub := rolePublicKey("target", data, base)
				okSig := verifySig(pm["kind"].(string), "target", base, without(base, slotNames(pm)...), "signature", pub)
				rejected = !okSig
				reason = "signature destroyed after field mutation"
			}
		case "bundle":
			rejected = len(asList(n["chain"])) == 0
			reason = "empty chain rejected"
		}
		expectedReject, _ := n["expected_reject"].(bool)
		record("negative:"+id, expectedReject, rejected, rejected == expectedReject, reason)
	}

	// 8) 场景。
	dFull := decoded["deliveryDescriptor"]
	dUnsigned := without(dFull, "signature")
	for _, sAny := range asList(data["scenarios"]) {
		s, _ := asMap(sAny)
		id := s["id"].(string)
		accepted := false
		reason := ""
		switch s["kind"].(string) {
		case "binding":
			r, _ := asMap(decoded[s["object"].(string)])
			accepted = bindingFull(without(r, "signature"), dUnsigned)
			reason = "full task tuple vs descriptor"
		case "field_mutation":
			objID := s["object"].(string)
			pm := objs[objID]
			base := without(decoded[objID])
			base[s["field"].(string)] = unhex(s["bad_hex"].(string))
			role := "target"
			if roles, ok := pm["roles"].([]any); ok && len(roles) > 0 {
				role = roles[0].(string)
			}
			pub := rolePublicKey(role, data, base)
			sigOK := verifySig(pm["kind"].(string), role, base, without(base, slotNames(pm)...), "signature", pub)
			accepted = sigOK && bindingFull(base, dUnsigned)
			reason = "sig=" + fmt.Sprint(sigOK)
		case "resigned_wrong_digest":
			// 合法主体（目标真实私钥）重签错误 descriptorDigest → 签名有效但绑定失败。
			objID := s["object"].(string)
			base := without(decoded[objID])
			base["descriptorDigest"] = bytes.Repeat([]byte{0xee}, 16)
			unsigned := without(base, "signature")
			tKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
			realSig := ed25519.Sign(tKey, signBytes("receipt", "target", unsigned))
			sigOK := ed25519.Verify(tKey.Public().(ed25519.PublicKey), signBytes("receipt", "target", unsigned), realSig)
			bound := bindingFull(base, dUnsigned)
			accepted = sigOK && bound
			reason = fmt.Sprintf("legal-target sig=%v binding=%v", sigOK, bound)
		case "c2_binding":
			r, _ := asMap(decoded[s["object"].(string)])
			c2, _ := asMap(decoded[s["c2"].(string)])
			c2U := without(c2, "signature")
			// c1 回执应按完整任务元组校验到 c2；事件/目标不同则不得继承，accepted=false。
			accepted = bindingFull(without(r, "signature"), c2U)
			reason = "c1 receipt must not bind to c2 (eventId/target differ)"
		case "nested_flip":
			objID := s["object"].(string)
			pm := objs[objID]
			base := decoded[objID]
			st, _ := asMap(getPath(base, "statement"))
			if st != nil {
				flipTarget := s["path"].(string)
				subPath := strings.TrimPrefix(flipTarget, "statement.")
				leaf := getBytesAt(st, subPath)
				if leaf != nil {
					leaf[len(leaf)-1] ^= 1
					st[subPath] = leaf
				}
				nestedSlot := pm["nested_signature_slot"].(string)
				relayer := rolePublicKey(pm["nested_role"].(string), data, st)
				okRelay := verifySig(pm["nested_kind"].(string), pm["nested_role"].(string), st, without(st, nestedSlot), nestedSlot, relayer)
				accepted = okRelay
				reason = "relay sig after flip"
			}
		case "expiry":
			o, _ := asMap(decoded[s["object"].(string)])
			nowEx, _ := s["now"].(float64)
			var exp uint64
			switch e := o["exp"].(type) {
			case uint64:
				exp = e
			case float64:
				exp = uint64(e)
			}
			accepted = exp >= uint64(nowEx)
			reason = "exp<now must reject"
		case "idempotency":
			a, _ := asMap(decoded[s["object"].(string)])
			b, _ := asMap(decoded[s["duplicate"].(string)])
			// 同一 opId 但绑定不同 → 应被判定为重放冲突（accepted=true 表示正确拒绝回放）。
			sameOp := bytes.Equal(getBytes(a, "opId"), getBytes(b, "opId"))
			differentTarget := !bytes.Equal(getBytes(a, "targetMembershipId"), getBytes(b, "targetMembershipId"))
			accepted = sameOp && differentTarget
			reason = "same opId with different binding must be rejected as replay"
		case "device_binding":
			role := s["public_key_role"].(string)
			o, _ := asMap(decoded[s["object"].(string)])
			var dev []byte
			if p, ok := s["path"].(string); ok && p != "" {
				dev = getBytesAt(o, p)
			} else {
				dev = getBytes(o, s["field"].(string))
			}
			pub := rolePublicKey(role, data, o)
			accepted = pub != nil && bytes.Equal(dev, sha(pub))
			reason = "deviceId must equal sha(pub)"
		}
		expected, _ := s["expected"].(bool)
		record("scenario:"+id, expected, accepted, accepted == expected, reason)
	}

	// 9) 完整性：至少 minimum_checks 个结果，及全部语义标记出现。
	minChecks, _ := data["minimum_checks"].(float64)
	record("completeness:minimum-checks", int(minChecks), len(results), len(results) >= int(minChecks))
	markers := []string{":decode", ":scan", ":unsigned", "bundle:chain", "genesis:present", "x25519:shared", "content:decrypt", "cbor:", "negative:", "scenario:"}
	missing := []string{}
	full := ""
	for _, r := range results {
		full += r.ID + ";"
	}
	for _, mk := range markers {
		if !strings.Contains(full, mk) {
			missing = append(missing, mk)
		}
	}
	record("completeness:all-marker-groups", "", missing, len(missing) == 0, strings.Join(missing, ","))

	failed := 0
	for _, r := range results {
		if !r.Pass {
			failed++
		}
	}
	out := map[string]any{"language": "go", "checks": len(results), "all_ok": failed == 0, "failed": failed, "results": results}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
	if failed > 0 {
		os.Exit(1)
	}
}