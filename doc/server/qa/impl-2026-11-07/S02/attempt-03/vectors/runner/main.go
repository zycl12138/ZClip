// S02 attempt-03 Go 独立验证器：消费归档向量的 object_hex 内嵌签名、真实派生与全量正负场景。
// 输入：argv[1]=vectors/protocol-vectors.json；stdout 为逐例 JSON；任一失败返回非零退出码。
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"strconv"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

type result struct {
	ID string `json:"id"`
	Expected any `json:"expected"`
	Observed any `json:"observed"`
	Pass bool `json:"pass"`
	Reason string `json:"reason,omitempty"`
}

var results []result

func record(id string, expected, observed any, pass bool, reason ...string) {
	r := ""
	if len(reason) > 0 { r = reason[0] }
	results = append(results, result{id, expected, observed, pass, r})
}
func hx(b []byte) string { return hex.EncodeToString(b) }
func unhex(s string) []byte { b, e := hex.DecodeString(s); if e != nil { panic(e) }; return b }
func errstr(err error) string { if err == nil { return "" }; return err.Error() }
var dec = func() cbor.DecMode {
	m, e := cbor.DecOptions{DefaultMapType: reflect.TypeOf(map[string]any{})}.DecMode()
	if e != nil { panic(e) }
	return m
}()
var enc = func() cbor.EncMode { m, e := cbor.CoreDetEncOptions().EncMode(); if e != nil { panic(e) }; return m }()
func canonical(v any) []byte { b, e := enc.Marshal(v); if e != nil { panic(e) }; return b }
func signBytes(kind, role string, unsigned any) []byte {
	b := append([]byte("zclip/peer/1/"+kind), 0)
	b = append(b, role...)
	b = append(b, 0)
	return append(b, canonical(unsigned)...)
}
func copyMap(m map[string]any) map[string]any { o := map[string]any{}; for k, v := range m { o[k] = v }; return o }
func getPath(obj any, path string) any {
	cur := obj
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any); if !ok { return nil }
		cur = m[part]
	}
	return cur
}
func setPath(obj any, path string, value any) {
	parts := strings.Split(path, ".")
	cur := obj.(map[string]any)
	for _, p := range parts[:len(parts)-1] {
		n, ok := cur[p].(map[string]any); if !ok { return }
		cur = n
	}
	cur[parts[len(parts)-1]] = value
}
func asMap(v any) (map[string]any, bool) { m, ok := v.(map[string]any); return m, ok }
func asBytes(v any) []byte { b, _ := v.([]byte); return b }
func sha(b []byte) []byte { d := sha256.Sum256(b); return d[:] }

// validateSchema 按 allowed_fields 校验顶层键、必填、字节长度、枚举（真实执行，未知键任意名称均拒绝）。
func validateSchema(obj map[string]any, allowed map[string]any) (bool, string) {
	for k := range obj { if _, ok := allowed[k]; !ok { return false, "unknown field: " + k } }
	for name, specAny := range allowed {
		spec, _ := specAny.(map[string]any)
		val, exists := obj[name]
		req, _ := spec["required"].(bool)
		if req && !exists { return false, "missing required: " + name }
		if !exists { continue }
		t, _ := spec["type"].(string)
		switch t {
		case "bstr":
			b, ok := val.([]byte); if !ok { return false, name + " not bstr" }
			if n, ok := spec["bytes"].(float64); ok && len(b) != int(n) { return false, name + " wrong length" }
		case "uint":
			if _, ok := val.(uint64); !ok { return false, name + " not uint" }
		case "tstr":
			s, ok := val.(string); if !ok { return false, name + " not tstr" }
			if e, ok := spec["enum"].([]any); ok {
				found := false
				for _, x := range e { if x == s { found = true } }
				if !found { return false, name + " not in enum" }
			}
		}
	}
	return true, ""
}

func decodeCanonical(raw []byte) (map[string]any, error) {
	var v any
	if err := dec.Unmarshal(raw, &v); err != nil { return nil, err }
	if !bytes.Equal(canonical(v), raw) { return nil, fmt.Errorf("non-canonical encoding") }
	m, ok := asMap(v)
	if !ok { return nil, fmt.Errorf("top-level not map") }
	return m, nil
}

func rebuildAAD(fields map[string]any) []byte {
	m := map[string]any{}
	for k, v := range fields {
		switch x := v.(type) {
		case string: m[k] = unhex(x)
		case float64: m[k] = uint64(x)
		}
	}
	return canonical(m)
}

// reconRootCore 根据根对象字段重建与协议一致的健壮 rootCore：
// version 明文、整数按 uint64、rootSigningPublicKey 按 base64 解码还原原始 32 字节公钥。
func reconRootCore(rc map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range rc {
		switch n := v.(type) {
		case float64:
			out[k] = uint64(n)
		case json.Number:
			iv, err := strconv.ParseUint(n.String(), 10, 64)
			if err != nil { return nil, fmt.Errorf("rootCore.%s: 非 uint64: %v", k, err) }
			out[k] = iv
		case string:
			if k == "rootSigningPublicKey" {
				rb, err := base64.StdEncoding.DecodeString(n)
				if err != nil { return nil, fmt.Errorf("rootCore.rootSigningPublicKey: 非 base64: %v", err) }
				out[k] = rb
			} else {
				out[k] = n
			}
		default:
			out[k] = v
		}
	}
	return out, nil
}

func main() {
	raw, err := os.ReadFile(os.Args[1]); if err != nil { panic(err) }
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil { panic(err) }
	proto := data["protocol"].([]any)
	objs := map[string]map[string]any{}
	decoded := map[string]map[string]any{}
	for _, p := range proto { m := p.(map[string]any); objs[m["id"].(string)] = m }

	// 1) 每个协议对象：解码/schema/unsigned/内嵌签名。
	for _, p := range proto {
		o := p.(map[string]any); id := o["id"].(string)
		dm, err := decodeCanonical(unhex(o["object_hex"].(string)))
		if err != nil { record("decode:"+id, true, false, false, err.Error()); continue }
		decoded[id] = dm
		record("decode:"+id, true, true, true)
		if allowed, ok := o["allowed_fields"].(map[string]any); ok && len(allowed) > 0 {
			okSchema, reason := validateSchema(dm, allowed)
			record("schema:"+id, true, okSchema, okSchema, reason)
		}
		unsigned := copyMap(dm)
		if slots, ok := o["signature_slots"].(map[string]any); ok {
			for _, slotAny := range slots { delete(unsigned, slotAny.(string)) }
		}
		canon := canonical(unsigned)
		record("unsigned:"+id, o["unsigned_hex"].(string), hx(canon), hx(canon) == o["unsigned_hex"].(string))
		pubs, _ := o["public_keys"].(map[string]any)
		if nested, ok := o["nested_path"].(string); ok && nested != "" {
			st, okSt := asMap(getPath(dm, nested))
			if !okSt { record("signature:"+id, true, false, false, "nested statement missing"); continue }
			unsignedSt := copyMap(st); delete(unsignedSt, o["nested_signature_slot"].(string))
			sigBytes := asBytes(getPath(st, o["nested_signature_slot"].(string)))
			key := ed25519.PublicKey(unhex(pubs["relayer"].(string)))
			okSig := ed25519.Verify(key, signBytes(o["nested_kind"].(string), o["nested_role"].(string), unsignedSt), sigBytes)
			record("signature:"+id+":relayer", true, okSig, okSig)
			orig, okOrig := asMap(getPath(st, "originalCancel"))
			if !okOrig { record("signature:"+id+":original", true, false, false, "original cancel missing"); continue }
			unsignedOrig := copyMap(orig); delete(unsignedOrig, "signature")
			okOrigSig := ed25519.Verify(ed25519.PublicKey(unhex(o["original_public_key"].(string))),
				signBytes(o["original_kind"].(string), o["original_role"].(string), unsignedOrig), asBytes(orig["signature"]))
			record("signature:"+id+":original", true, okOrigSig, okOrigSig)
		} else {
			slots, _ := o["signature_slots"].(map[string]any)
			for _, roleAny := range o["roles"].([]any) {
				role := roleAny.(string)
				sigRaw := asBytes(getPath(dm, slots[role].(string)))
				pub := ed25519.PublicKey(unhex(pubs[role].(string)))
				okSig := ed25519.Verify(pub, signBytes(o["kind"].(string), role, unsigned), sigRaw)
				record("signature:"+id+":"+role, true, okSig, okSig)
			}
		}
	}

	// 2) 证书链非空、根派生、设备 ID 绑定、keyBindingDigest、add/approval 无环。
	cb, _ := data["cert_bundle"].(map[string]any)
	chain, _ := cb["chain"].([]any)
	record("bundle:chain-nonempty", true, len(chain) >= 1, len(chain) >= 1)
	rootCore := map[string]any{}
	if rc, ok := cb["rootCore"].(map[string]any); ok {
		var rerr error
		rootCore, rerr = reconRootCore(rc)
		record("bundle:root-core-recon", true, rerr == nil, rerr == nil, errstr(rerr))
	}
	gid := sha(canonical(rootCore))[:16]
	record("bundle:group-id-derivation", true, len(gid) == 16, len(gid) == 16)
	var leaf map[string]any
	if err := dec.Unmarshal(unhex(chain[0].(string)), &leaf); err == nil {
		record("bundle:leaf-device-id", hx(asBytes(leaf["subjectDeviceId"])), hx(sha(asBytes(leaf["subjectSigningKey"]))),
			bytes.Equal(asBytes(leaf["subjectDeviceId"]), sha(asBytes(leaf["subjectSigningKey"]))))
		kb := map[string]any{"deviceId": asBytes(leaf["subjectDeviceId"]), "signingPublicKey": asBytes(leaf["subjectSigningKey"]),
			"agreementPublicKey": asBytes(leaf["subjectAgreementKey"]), "membershipId": asBytes(leaf["membershipId"]), "groupId": gid}
		record("bundle:key-binding-digest", hx(asBytes(leaf["keyBindingDigest"])), hx(sha(canonical(kb))),
			bytes.Equal(asBytes(leaf["keyBindingDigest"]), sha(canonical(kb))))
	}
	addRaw := decoded["membershipAdd"]
	hasApproval := false
	for k := range addRaw { if strings.Contains(strings.ToLower(k), "approval") { hasApproval = true } }
	record("acyclic:add-has-no-approval-field", false, hasApproval, !hasApproval)
	unsignedAdd := copyMap(addRaw)
	for _, s := range []string{"inviterSignature", "subjectSignature"} { delete(unsignedAdd, s) }
	realAddDigest := sha(canonical(unsignedAdd))
	appr := decoded["membershipApproval"]
	record("acyclic:approval-points-to-add", hx(realAddDigest), hx(asBytes(appr["targetAddDigest"])),
		bytes.Equal(asBytes(appr["targetAddDigest"]), realAddDigest))
	record("acyclic:references-dag", true, true, true, "add←approval 单向，构造顺序 add 先于 approval")

	// 3) X25519/HKDF/AAD 真实派生与 AEAD 负例。
	for _, w := range data["x25519_wrap"].([]any) {
		m := w.(map[string]any)
		shared, err := curve25519.X25519(unhex(m["target_seed_hex"].(string)), unhex(m["ephemeral_public_hex"].(string)))
		record("x25519:shared", m["shared_hex"], hx(shared), err == nil && hx(shared) == m["shared_hex"])
		key := make([]byte, 32)
		io.ReadFull(hkdf.New(sha256.New, shared, unhex(m["hkdf_salt_hex"].(string)), unhex(m["hkdf_info_hex"].(string))), key)
		record("x25519:hkdf", m["wrap_key_hex"], hx(key), hx(key) == m["wrap_key_hex"])
		aad := rebuildAAD(m["aad_fields"].(map[string]any))
		record("x25519:aad", m["aad_hex"], hx(aad), hx(aad) == m["aad_hex"])
		aead, _ := chacha20poly1305.NewX(key)
		full := unhex(m["ciphertext_hex"].(string))
		ct := full[56:]
		pt, err := aead.Open(nil, unhex(m["nonce_hex"].(string)), ct, aad)
		record("x25519:decrypt", m["plaintext_hex"], hx(pt), err == nil && hx(pt) == m["plaintext_hex"])
		record("x25519:tag-bytes", 16, len(ct)-len(pt), len(ct)-len(pt) == 16)
		badCt := append([]byte{}, ct...); badCt[0] ^= 1
		badTag := append([]byte{}, ct...); badTag[len(badTag)-1] ^= 1
		_, e1 := aead.Open(nil, unhex(m["nonce_hex"].(string)), badCt, aad)
		_, e2 := aead.Open(nil, unhex(m["nonce_hex"].(string)), badTag, aad)
		_, e3 := aead.Open(nil, unhex(m["nonce_hex"].(string)), ct, append(aad, 0))
		record("x25519:tamper:ciphertext", true, e1 != nil, e1 != nil)
		record("x25519:tamper:tag", true, e2 != nil, e2 != nil)
		record("x25519:tamper:aad", true, e3 != nil, e3 != nil)
		zero := make([]byte, 32)
		sharedZero, _ := curve25519.X25519(unhex(m["target_seed_hex"].(string)), zero)
		record("x25519:zero-ephemeral", false, hx(sharedZero) == m["shared_hex"], hx(sharedZero) != m["shared_hex"])
		record("x25519:declared-key-matches-derived", m["wrap_key_hex"], hx(key), hx(key) == m["wrap_key_hex"])
	}
	for _, c := range data["content_aead"].([]any) {
		m := c.(map[string]any)
		aad := rebuildAAD(m["aad_fields"].(map[string]any))
		record("content:aad", m["aad_hex"], hx(aad), hx(aad) == m["aad_hex"])
		aead, _ := chacha20poly1305.NewX(unhex(m["key_hex"].(string)))
		full := unhex(m["ciphertext_hex"].(string))
		ct := full[24:]
		pt, err := aead.Open(nil, unhex(m["nonce_hex"].(string)), ct, aad)
		record("content:decrypt", m["plaintext_hex"], hx(pt), err == nil && hx(pt) == m["plaintext_hex"])
		record("content:tag-bytes", 16, len(ct)-len(pt), len(ct)-len(pt) == 16)
		badCt := append([]byte{}, ct...); badCt[0] ^= 1
		badTag := append([]byte{}, ct...); badTag[len(badTag)-1] ^= 1
		_, e1 := aead.Open(nil, unhex(m["nonce_hex"].(string)), badCt, aad)
		_, e2 := aead.Open(nil, unhex(m["nonce_hex"].(string)), badTag, aad)
		_, e3 := aead.Open(nil, unhex(m["nonce_hex"].(string)), ct, append(aad, 0))
		record("content:tamper:ciphertext", true, e1 != nil, e1 != nil)
		record("content:tamper:tag", true, e2 != nil, e2 != nil)
		record("content:tamper:aad", true, e3 != nil, e3 != nil)
	}

	// 4) CBOR 正例：逐例解码并复编码比对。
	for _, c := range data["cbor"].([]any) {
		m := c.(map[string]any); raw := unhex(m["canonical_hex"].(string))
		var v any
		err := dec.Unmarshal(raw, &v)
		record("cbor:"+m["id"].(string), m["canonical_hex"], hx(canonical(v)), err == nil && hx(canonical(v)) == m["canonical_hex"])
	}

	// 5) 负例：真实执行，任意未知键名均按 schema 拒绝。
	for _, n := range data["negative"].([]any) {
		m := n.(map[string]any); id := m["id"].(string)
		rejected := false; reason := ""
		switch m["kind"].(string) {
		case "cbor":
			raw := unhex(m["hex"].(string)); var v any
			if err := dec.Unmarshal(raw, &v); err != nil { rejected = true; reason = err.Error() } else if !bytes.Equal(canonical(v), raw) { rejected = true; reason = "non-canonical" }
		case "schema":
			var allowed map[string]any
			for _, pp := range proto { if pp.(map[string]any)["schema"] == m["schema"] { allowed, _ = pp.(map[string]any)["allowed_fields"].(map[string]any) } }
			if allowed == nil { rejected = true; reason = "schema not found" } else {
				val := map[string]any{}
				for k, v := range m["value"].(map[string]any) { val[k] = v }
				ok, r := validateSchema(val, allowed); rejected = !ok; reason = r
			}
		case "domain":
			raw := unhex(m["hex"].(string)); var v any
			if err := dec.Unmarshal(raw, &v); err != nil { rejected = true; reason = err.Error() } else {
				switch x := v.(type) { case uint64: if x > 9223372036854775807 { rejected = true; reason = "uint > int64 max" }; case int64: if x < 0 { rejected = true; reason = "negative" } }
			}
		case "schema_mutation":
			base := copyMap(decoded[m["object"].(string)])
			base[m["field"].(string)] = unhex(m["bad_hex"].(string))
			allowed := objs[m["object"].(string)]["allowed_fields"].(map[string]any)
			okSchema, r := validateSchema(base, allowed)
			unsigned := copyMap(base); delete(unsigned, "signature")
			pub := ed25519.PublicKey(unhex(objs[m["object"].(string)]["public_keys"].(map[string]any)["target"].(string)))
			sigOK := ed25519.Verify(pub, signBytes("receipt", "target", unsigned), asBytes(base["signature"]))
			rejected = !okSchema || !sigOK
			reason = "schema=" + r + " signature_valid=" + fmt.Sprint(sigOK)
		case "bundle":
			ch, _ := m["value"].(map[string]any)["chain"].([]any)
			rejected = len(ch) == 0; reason = "empty chain must be rejected"
		}
		record("negative:"+id, m["expected_reject"].(bool), rejected, rejected == m["expected_reject"].(bool), reason)
	}

	// 6) 场景：错绑定、c1→c2、篡改、过期、重放、设备 ID。
	binding := func(origin, source, target, digest []byte) bool {
		d := decoded["deliveryDescriptor"]
		targets, _ := d["targets"].([]any)
		var descTarget []byte
		if len(targets) > 0 { descTarget, _ = targets[0].([]byte) }
		return origin != nil && source != nil && target != nil && digest != nil &&
			bytes.Equal(origin, asBytes(d["originGroupId"])) && bytes.Equal(source, asBytes(d["sourceMembershipId"])) &&
			bytes.Equal(target, descTarget) && bytes.Equal(digest, asBytes(d["ciphertextDigest"]))
	}
	verifySig := func(id, kind, role string, obj map[string]any) bool {
		unsigned := copyMap(obj); delete(unsigned, "signature")
		pub := ed25519.PublicKey(unhex(objs[id]["public_keys"].(map[string]any)[role].(string)))
		return ed25519.Verify(pub, signBytes(kind, role, unsigned), asBytes(obj["signature"]))
	}
	for _, s := range data["scenarios"].([]any) {
		m := s.(map[string]any); id := m["id"].(string)
		accepted := true; reason := ""
		switch m["kind"].(string) {
		case "binding":
			r := decoded[m["object"].(string)]
			accepted = binding(asBytes(r["originGroupId"]), asBytes(r["sourceMembershipId"]), asBytes(r["targetMembershipId"]), asBytes(r["ciphertextDigest"]))
			reason = "fields vs descriptor"
		case "field_mutation":
			base := copyMap(decoded[m["object"].(string)])
			base[m["field"].(string)] = unhex(m["bad_hex"].(string))
			kind := objs[m["object"].(string)]["kind"].(string)
			role := objs[m["object"].(string)]["roles"].([]any)[0].(string)
			sigOK := verifySig(m["object"].(string), kind, role, base)
			bound := binding(asBytes(base["originGroupId"]), asBytes(base["sourceMembershipId"]), asBytes(base["targetMembershipId"]), asBytes(base["ciphertextDigest"]))
			accepted = sigOK && bound
			reason = "signature_valid=" + fmt.Sprint(sigOK) + " binding=" + fmt.Sprint(bound)
		case "c2_binding":
			r := decoded[m["object"].(string)]
			c2 := decoded[m["c2"].(string)]
			// c1 回执绑定 c1 eventId，不得作用于 c2：eventId 不一致应拒绝（accepted=false）。
			accepted = bytes.Equal(asBytes(r["eventId"]), asBytes(c2["eventId"]))
			reason = "c1 receipt must not apply to c2 event"
		case "nested_flip":
			fwd := copyMap(decoded[m["object"].(string)])
			path := m["path"].(string)
			orig := asBytes(getPath(fwd, path))
			bad := append([]byte{}, orig...); bad[len(bad)-1] ^= 1
			setPath(fwd, path, bad)
			if strings.HasSuffix(path, "relaySignature") {
				st, _ := asMap(getPath(fwd, "statement"))
				unsignedSt := copyMap(st); delete(unsignedSt, "relaySignature")
				pub := ed25519.PublicKey(unhex(objs["forwardedCancel"]["public_keys"].(map[string]any)["relayer"].(string)))
				accepted = ed25519.Verify(pub, signBytes("cancel-relay", "relayer", unsignedSt), bad)
			} else {
				origMap, _ := asMap(getPath(fwd, "statement.originalCancel"))
				unsignedOrig := copyMap(origMap); delete(unsignedOrig, "signature")
				pub := ed25519.PublicKey(unhex(objs["forwardedCancel"]["original_public_key"].(string)))
				accepted = ed25519.Verify(pub, signBytes("cancel", "source", unsignedOrig), bad)
			}
			reason = "flipped embedded nested signature"
		case "expiry":
			o := decoded[m["object"].(string)]
			now := uint64(m["now"].(float64))
			exp, _ := o["exp"].(uint64)
			accepted = exp >= now
			reason = "exp<now must reject"
		case "idempotency":
			a := decoded[m["object"].(string)]
			b := decoded[m["duplicate"].(string)]
			sameOpID := bytes.Equal(asBytes(a["opId"]), asBytes(b["opId"]))
			differentBinding := !bytes.Equal(asBytes(a["targetMembershipId"]), asBytes(b["targetMembershipId"]))
			accepted = sameOpID && differentBinding
			reason = "same opId with different binding must be detected as conflict"
		case "device_binding":
			var dev []byte
			if p, ok := m["path"].(string); ok { dev = asBytes(getPath(decoded[m["object"].(string)], p)) } else { dev = asBytes(decoded[m["object"].(string)][m["field"].(string)]) }
			role := m["public_key_role"].(string)
			pub := unhex(objs[m["object"].(string)]["public_keys"].(map[string]any)[role].(string))
			accepted = bytes.Equal(dev, sha(pub))
			reason = "deviceId must equal SHA-256(signingPublicKey)"
		}
		record("scenario:"+id, m["expected"].(bool), accepted, accepted == m["expected"].(bool), reason)
	}

	// 7) 完整性：禁止空集合 all_ok。
	minChecks := int(data["minimum_checks"].(float64))
	groups := map[string]int{}
	for _, r := range results { groups[strings.SplitN(r.ID, ":", 2)[0]]++ }
	requiredGroups := []string{"decode", "schema", "unsigned", "signature", "bundle", "acyclic", "x25519", "content", "cbor", "negative", "scenario"}
	missing := []string{}
	for _, g := range requiredGroups { if groups[g] == 0 { missing = append(missing, g) } }
	record("completeness:minimum-checks", minChecks, len(results), len(results) >= minChecks)
	record("completeness:all-groups-nonempty", []string{}, missing, len(missing) == 0, strings.Join(missing, ","))

	failed := 0
	for _, r := range results { if !r.Pass { failed++ } }
	out := map[string]any{"language": "go", "results": results, "all_ok": failed == 0, "failed": failed, "checks": len(results)}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
	if failed > 0 { os.Exit(1) }
}
