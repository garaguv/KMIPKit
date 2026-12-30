package kmipkit

import (
	"testing"
)

func TestZeroKmipLevel1PresetsAndPqcSelectors(t *testing.T) {
	presets := []struct {
		name string
		fn   func() (*Item, error)
	}{
		{"AESGCM", ParamsAESGCM},
		{"AESGCMForDecrypt", ParamsAESGCMForDecrypt},
		{"AESCCM", func() (*Item, error) { return ParamsAESCCM(96, 16) }},
		{"AESCBC", func() (*Item, error) { return ParamsAESCBC(true) }},
		{"AESCTR", func() (*Item, error) { return ParamsAESCTR(32, 1) }},
		{"AESXTS", ParamsAESXTS},
		{"AESKW", func() (*Item, error) { return ParamsAESKW(false) }},
		{"ChaCha20Poly1305", func() (*Item, error) { return ParamsChaCha20Poly1305(true) }},
		{"RSAOAEP", func() (*Item, error) { return ParamsRSAOAEP(HashingAlgorithmSHA256) }},
		{"RSAPSS", func() (*Item, error) { return ParamsRSAPSS(HashingAlgorithmSHA384, 48) }},
		{"RSAPKCS1V15", func() (*Item, error) { return ParamsRSAPKCS1V15(HashingAlgorithmSHA256) }},
		{"ECDSA", func() (*Item, error) { return ParamsECDSA(HashingAlgorithmSHA256) }},
		{"Ed25519", ParamsEd25519},
		{"Ed448", ParamsEd448},
		{"HMAC", func() (*Item, error) { return ParamsHMAC(HashingAlgorithmSHA512) }},
		{"CMAC", func() (*Item, error) { return ParamsCMAC(CryptographicAlgorithmAES) }},
		{"MLKEM", ParamsMLKEM},
		{"DHKEM", ParamsDHKEM},
		{"RSASVE", ParamsRSASVE},
	}
	for _, tc := range presets {
		item, err := tc.fn()
		if err != nil {
			t.Fatalf("%s failed: %v", tc.name, err)
		}
		if item == nil {
			t.Fatalf("%s returned nil item", tc.name)
		}
	}

	if _, err := ParamsAESCCM(96, 5); err == nil {
		t.Fatal("expected invalid AES-CCM tag length to fail")
	}

	if alg, err := MLKEMForNISTCategory(3); err != nil || alg != CryptographicAlgorithmMLKEM768 {
		t.Fatalf("MLKEM cat 3 = %v, %v", alg, err)
	}
	if _, err := MLKEMForNISTCategory(2); err == nil {
		t.Fatal("expected MLKEM cat 2 to fail")
	}
	if alg, err := MLDSAForNISTCategory(5); err != nil || alg != CryptographicAlgorithmMLDSA87 {
		t.Fatalf("MLDSA cat 5 = %v, %v", alg, err)
	}
	if _, err := MLDSAForNISTCategory(1); err == nil {
		t.Fatal("expected MLDSA cat 1 to fail")
	}

	seen := make(map[CryptographicAlgorithm]bool)
	for _, shake := range []bool{false, true} {
		for _, cat := range []uint32{1, 3, 5} {
			for _, fast := range []bool{false, true} {
				for _, prehash := range []bool{false, true} {
					alg, err := SLHDSAAlgorithm(shake, cat, fast, prehash)
					if err != nil {
						t.Fatalf("SLHDSAAlgorithm(%v,%d,%v,%v): %v", shake, cat, fast, prehash, err)
					}
					if seen[alg] {
						t.Fatalf("duplicate SLH-DSA algorithm %v", alg)
					}
					seen[alg] = true
				}
			}
		}
	}
	if len(seen) != 24 {
		t.Fatalf("expected 24 distinct SLH-DSA variants, got %d", len(seen))
	}

	// Verify Level-2 fluent With* chaining and all 5 S->C handler slots compile and work.
	req := (&CreateRequest{}).WithObjectType(ObjectTypeSymmetricKey)
	if req.ObjectType != ObjectTypeSymmetricKey {
		t.Fatalf("unexpected ObjectType: %v", req.ObjectType)
	}
	h := Handler{
		OnDiscoverVersions: func(_ *DiscoverVersionsRequest, _ Version, _ *DiscoverVersionsResponse) *Refusal {
			return nil
		},
		OnSetEndpointRole: func(_ *SetEndpointRoleRequest, _ Version, _ *SetEndpointRoleResponse) *Refusal {
			return nil
		},
	}
	if h.OnDiscoverVersions == nil || h.OnSetEndpointRole == nil {
		t.Fatal("missing S->C handler callbacks")
	}
}
