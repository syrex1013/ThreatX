package web3inv

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFoundryAndPermitGeneration(t *testing.T) {
	src := GenerateFoundryTest(ForkTestSpec{
		TestName: "testOwnershipInvariant", Contract: "Vault", Address: "0x1111111111111111111111111111111111111111",
		Function: "owner", ExpectedReturn: "address(0)", InvariantNote: "owner must never be zero",
	})
	for _, want := range []string{"pragma solidity", "vm.createSelectFork", "owner()", "assertEq", "Invariant: owner must never be zero", "0x1111111111111111111111111111111111111111"} {
		if !strings.Contains(src, want) {
			t.Errorf("generated fork test missing %q:\n%s", want, src)
		}
	}
	rev := GenerateFoundryTest(ForkTestSpec{Contract: "Vault", Function: "renounceOwnership()", ExpectRevert: true})
	if !strings.Contains(rev, "vm.expectRevert()") || !strings.Contains(rev, "renounceOwnership()") {
		t.Errorf("revert test missing logic:\n%s", rev)
	}
	permit := GeneratePermitReplayTest("USDC", "0x2222222222222222222222222222222222222222", "", "")
	for _, want := range []string{"testPermitReplayReverts", "vm.sign", "vm.expectRevert", "IERC2612"} {
		if !strings.Contains(permit, want) {
			t.Errorf("permit test missing %q", want)
		}
	}
}

func TestStorageDiffRPC(t *testing.T) {
	slots := EIP1967Slots()
	implSlot := slots["implementation"]
	adminSlot := slots["admin"]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "eth_chainId":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":"0x1"}`)
		case "eth_getStorageAt":
			var params []string
			for _, p := range req.Params {
				var s string
				_ = json.Unmarshal(p, &s)
				params = append(params, s)
			}
			slot := params[1]
			block := params[2]
			val := "0x" + strings.Repeat("0", 64)
			if slot == implSlot {
				if block == "100" {
					val = "0x" + strings.Repeat("0", 62) + "aa"
				} else {
					val = "0x" + strings.Repeat("0", 62) + "bb"
				}
			} else if slot == adminSlot {
				val = "0x" + strings.Repeat("0", 62) + "cc"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": val})
		}
	}))
	defer srv.Close()
	res := StorageDiff(context.Background(), srv.Client(), srv.URL, "0x1111111111111111111111111111111111111111", "100", "101", map[string]string{"custom": "0x01"})
	if res.Error != "" || res.ChainID != "0x1" || res.Changed != 1 {
		t.Fatalf("storage diff = %+v", res)
	}
	var changedSlot string
	for _, d := range res.Diffs {
		if d.Changed {
			changedSlot = d.Name
		}
	}
	if changedSlot != "implementation" {
		t.Fatalf("changed slot = %q diffs=%+v", changedSlot, res.Diffs)
	}
	bad := StorageDiff(context.Background(), srv.Client(), srv.URL, "not-an-address", "1", "2", nil)
	if bad.Error == "" {
		t.Fatal("expected invalid address error")
	}
}

func TestAuditABI(t *testing.T) {
	abi := `[
{"type":"function","name":"initialize","stateMutability":"nonpayable","inputs":[{"name":"owner","type":"address"}]},
{"type":"function","name":"upgradeTo","stateMutability":"nonpayable","inputs":[]},
{"type":"function","name":"permit","stateMutability":"nonpayable","inputs":[]},
{"type":"function","name":"multicall","stateMutability":"payable","inputs":[]},
{"type":"function","name":"balanceOf","stateMutability":"view","inputs":[]}
]`
	res := AuditABI(abi)
	if res.Error != "" || len(res.Findings) < 4 {
		t.Fatalf("audit = %+v", res)
	}
	kinds := map[string]bool{}
	for _, f := range res.Findings {
		kinds[f.Kind] = true
	}
	for _, want := range []string{"initializer_surface", "upgradeability_surface", "permit_signature_surface", "arbitrary_call_surface"} {
		if !kinds[want] {
			t.Errorf("missing %s in %+v", want, res.Findings)
		}
	}
	if _, err := json.Marshal(res); err != nil {
		t.Fatal(err)
	}
}
