// Package web3inv provides smart-contract invariant tooling: Foundry fork and
// permit-replay test generation, EIP-1967 proxy storage-slot diffing over JSON-RPC,
// and ABI access-control/initializer auditing.
package web3inv

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/sha3"
)

// ForkTestSpec describes a generated Foundry fork test.
type ForkTestSpec struct {
	TestName       string   `json:"test_name,omitempty"`
	Contract       string   `json:"contract"`
	Address        string   `json:"address"`
	RPCEnv         string   `json:"rpc_env,omitempty"`
	Function       string   `json:"function"`
	Args           []string `json:"args,omitempty"`
	ExpectRevert   bool     `json:"expect_revert,omitempty"`
	ExpectedReturn string   `json:"expected_return,omitempty"`
	InvariantNote  string   `json:"invariant_note,omitempty"`
}

// GenerateFoundryTest emits a forge-std Solidity test harness for a fork test.
func GenerateFoundryTest(spec ForkTestSpec) string {
	name := sanitizeIdent(spec.TestName)
	if name == "" {
		name = "testInvariant_" + sanitizeIdent(spec.Contract)
	} else if !strings.HasPrefix(strings.ToLower(name), "test") {
		name = "test_" + name
	}
	contract := sanitizeIdent(spec.Contract)
	if contract == "" {
		contract = "Target"
	}
	env := strings.TrimSpace(spec.RPCEnv)
	if env == "" {
		env = "RPC_URL"
	}
	addr := strings.TrimSpace(spec.Address)
	if addr == "" {
		addr = "0x0000000000000000000000000000000000000000"
	}
	fn := strings.TrimSpace(spec.Function)
	if fn == "" {
		fn = "owner()"
	}
	args := strings.Join(spec.Args, ", ")
	call := fmt.Sprintf("ITarget(target).%s", fn)
	if fn == "renounceOwnership()" || fn == "pause()" || fn == "unpause()" {
		call = "ITarget(target)." + fn
	} else if strings.Contains(fn, "(") {
		call = "ITarget(target)." + fn
		if args != "" {
			call = strings.TrimSuffix(call, ")") + args + ")"
		}
	} else {
		call = fmt.Sprintf("ITarget(target).%s()", fn)
		if args != "" {
			// Args refer to a function with arguments.
			call = fmt.Sprintf("ITarget(target).%s(%s)", fn, args)
		}
	}
	var b strings.Builder
	b.WriteString("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n\n")
	b.WriteString("import {Test} from \"forge-std/Test.sol\";\n\n")
	fmt.Fprintf(&b, "interface ITarget {\n    function %s external;\n}\n\n", signatureStub(fn, args))
	b.WriteString("contract GeneratedForkInvariantTest is Test {\n")
	fmt.Fprintf(&b, "    address internal constant target = %s;\n\n", addr)
	b.WriteString("    function setUp() public {\n")
	fmt.Fprintf(&b, "        vm.createSelectFork(vm.envString(\"%s\"));\n", env)
	b.WriteString("    }\n\n")
	if strings.TrimSpace(spec.InvariantNote) != "" {
		fmt.Fprintf(&b, "    // Invariant: %s\n", strings.ReplaceAll(spec.InvariantNote, "\n", " "))
	}
	fmt.Fprintf(&b, "    function %s() public {\n", name)
	if spec.ExpectRevert {
		b.WriteString("        vm.expectRevert();\n")
		fmt.Fprintf(&b, "        %s;\n", call)
	} else if strings.TrimSpace(spec.ExpectedReturn) != "" {
		fmt.Fprintf(&b, "        bytes memory ret = abi.encode(%s);\n", call)
		fmt.Fprintf(&b, "        assertEq(abi.decode(ret, (uint256)), uint256(%s));\n", spec.ExpectedReturn)
	} else {
		fmt.Fprintf(&b, "        %s;\n", call)
	}
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String()
}

func sanitizeIdent(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func signatureStub(fn, args string) string {
	if strings.Contains(fn, "(") {
		return fn + " external"
	}
	if args != "" {
		return fmt.Sprintf("%s(address) external", fn)
	}
	return fn + "() external"
}

// EIP1967Slots returns the standard proxy storage slots.
func EIP1967Slots() map[string]string {
	slot := func(label string) string {
		h := sha3.NewLegacyKeccak256()
		_, _ = h.Write([]byte(label))
		sum := h.Sum(nil)
		// subtract 1 from big-endian 256-bit integer
		for i := len(sum) - 1; i >= 0; i-- {
			if sum[i] != 0 {
				sum[i]--
				break
			}
			sum[i] = 0xff
		}
		return "0x" + hex.EncodeToString(sum)
	}
	return map[string]string{
		"implementation": slot("eip1967.proxy.implementation"),
		"admin":          slot("eip1967.proxy.admin"),
		"beacon":         slot("eip1967.proxy.beacon"),
		"rollback":       slot("eip1967.proxy.rollback"),
	}
}

// StorageSlotDiff reports one changed storage slot.
type StorageSlotDiff struct {
	Name    string `json:"name"`
	Slot    string `json:"slot"`
	Before  string `json:"before"`
	After   string `json:"after"`
	Changed bool   `json:"changed"`
}

type StorageDiffResult struct {
	RPCURL  string            `json:"rpc_url"`
	Address string            `json:"address"`
	BlockA  string            `json:"block_a"`
	BlockB  string            `json:"block_b"`
	ChainID string            `json:"chain_id,omitempty"`
	Diffs   []StorageSlotDiff `json:"diffs,omitempty"`
	Changed int               `json:"changed"`
	Error   string            `json:"error,omitempty"`
}

// StorageDiff compares EIP-1967 and extra slots between two blocks via JSON-RPC.
func StorageDiff(ctx context.Context, client *http.Client, rpcURL, address, blockA, blockB string, extraSlots map[string]string) StorageDiffResult {
	res := StorageDiffResult{RPCURL: rpcURL, Address: address, BlockA: blockA, BlockB: blockB}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	if !isHexAddress(address) {
		res.Error = "invalid address (expected 0x + 40 hex chars)"
		return res
	}
	chain, err := rpcCallString(ctx, client, rpcURL, "eth_chainId", []any{})
	if err == nil {
		res.ChainID = chain
	}
	slots := map[string]string{}
	for k, v := range EIP1967Slots() {
		slots[k] = v
	}
	for k, v := range extraSlots {
		slots[k] = normalizeSlot(v)
	}
	names := make([]string, 0, len(slots))
	for n := range slots {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		slot := slots[name]
		a, errA := rpcGetStorageAt(ctx, client, rpcURL, address, slot, blockA)
		b, errB := rpcGetStorageAt(ctx, client, rpcURL, address, slot, blockB)
		if errA != nil || errB != nil {
			res.Diffs = append(res.Diffs, StorageSlotDiff{Name: name, Slot: slot, Before: errString(errA), After: errString(errB)})
			continue
		}
		changed := a != b
		if changed {
			res.Changed++
		}
		res.Diffs = append(res.Diffs, StorageSlotDiff{Name: name, Slot: slot, Before: a, After: b, Changed: changed})
	}
	return res
}

func isHexAddress(s string) bool {
	if len(s) != 42 || !strings.HasPrefix(s, "0x") {
		return false
	}
	_, err := hex.DecodeString(s[2:])
	return err == nil
}

func normalizeSlot(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "0x") {
		if len(s) == 64 {
			return "0x" + s
		}
		if n, err := hex.DecodeString(strings.TrimPrefix(s, "0x")); err == nil && len(n) < 32 {
			return "0x" + strings.Repeat("0", 64-2*len(n)) + hex.EncodeToString(n)
		}
		return "0x" + strings.Repeat("0", 64-len(s)) + s
	}
	h := strings.TrimPrefix(s, "0x")
	if len(h) < 64 {
		h = strings.Repeat("0", 64-len(h)) + h
	}
	return "0x" + h
}

func rpcCallString(ctx context.Context, client *http.Client, rpcURL, method string, params []any) (string, error) {
	var out string
	if err := rpcCall(ctx, client, rpcURL, method, params, &out); err != nil {
		return "", err
	}
	return out, nil
}

func rpcGetStorageAt(ctx context.Context, client *http.Client, rpcURL, address, slot, block string) (string, error) {
	var out string
	if err := rpcCall(ctx, client, rpcURL, "eth_getStorageAt", []any{address, slot, block}, &out); err != nil {
		return "", err
	}
	return out, nil
}

func rpcCall(ctx context.Context, client *http.Client, rpcURL, method string, params []any, out any) error {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rpcURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("rpc HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var doc struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if doc.Error != nil {
		return errors.New(doc.Error.Message)
	}
	return json.Unmarshal(doc.Result, out)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return "error: " + err.Error()
}

// AccessFinding lists reviewable ABI-pattern access-control observations.
type AccessFinding struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Function string `json:"function,omitempty"`
	Detail   string `json:"detail"`
}

type AccessResult struct {
	Functions []string        `json:"functions,omitempty"`
	Findings  []AccessFinding `json:"findings,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// AuditABI analyzes a contract ABI JSON for initializer, owner, permit and
// privileged function surfaces.
func AuditABI(abiJSON string) AccessResult {
	res := AccessResult{}
	var items []struct {
		Type            string `json:"type"`
		Name            string `json:"name"`
		StateMutability string `json:"stateMutability"`
		Inputs          []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"inputs"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(abiJSON)), &items); err != nil {
		res.Error = "invalid ABI JSON: " + err.Error()
		return res
	}
	privRe := map[string]string{
		"initialize": "initializer", "init": "initializer",
		"setowner": "ownership", "transferownership": "ownership", "renounceownership": "ownership",
		"upgradeto": "upgradeability", "upgradetoandcall": "upgradeability", "changeadmin": "upgradeability",
		"grantrole": "role-control", "revokerole": "role-control", "addminter": "minting",
		"mint": "value-minting", "burn": "value-burning", "withdraw": "fund-withdrawal", "withdrawall": "fund-withdrawal",
		"pause": "emergency-control", "unpause": "emergency-control", "sweep": "fund-withdrawal",
	}
	for _, it := range items {
		if it.Type != "function" {
			continue
		}
		res.Functions = append(res.Functions, it.Name)
		low := strings.ToLower(it.Name)
		if kind, ok := privRe[low]; ok {
			sev := "info"
			switch kind {
			case "initializer":
				sev = "high"
				res.Findings = append(res.Findings, AccessFinding{Kind: "initializer_surface", Severity: sev, Function: it.Name, Detail: "initializer present — verify it is callable once (initializer modifier / initialized flag) and protected on implementation contracts"})
			case "upgradeability":
				sev = "medium"
				res.Findings = append(res.Findings, AccessFinding{Kind: "upgradeability_surface", Severity: sev, Function: it.Name, Detail: "upgrade/admin function present — verify access control and storage-layout safety"})
			case "ownership", "role-control", "fund-withdrawal", "minting", "value-minting", "emergency-control":
				res.Findings = append(res.Findings, AccessFinding{Kind: "privileged_function", Severity: sev, Function: it.Name, Detail: kind + " function present — verify caller authorization and eventing"})
			default:
				res.Findings = append(res.Findings, AccessFinding{Kind: "privileged_function", Severity: sev, Function: it.Name, Detail: kind})
			}
		}
		if low == "permit" || strings.HasPrefix(low, "permit") {
			res.Findings = append(res.Findings, AccessFinding{Kind: "permit_signature_surface", Severity: "medium", Function: it.Name, Detail: "EIP-2612-style permit surface — check nonce handling, deadline, signature malleability and replay across forks/chains"})
		}
		if strings.Contains(low, "delegate") || strings.Contains(low, "execute") || strings.Contains(low, "multicall") {
			res.Findings = append(res.Findings, AccessFinding{Kind: "arbitrary_call_surface", Severity: "medium", Function: it.Name, Detail: "delegated/external call surface — check msg.sender/context validation and reentrancy"})
		}
	}
	sort.Strings(res.Functions)
	return res
}

// GeneratePermitReplayTest emits a Foundry test that replays one permit
// signature and expects the second use to revert.
func GeneratePermitReplayTest(tokenName, tokenAddress, owner, spender string) string {
	name := sanitizeIdent(tokenName)
	if name == "" {
		name = "Token"
	}
	if strings.TrimSpace(tokenAddress) == "" {
		tokenAddress = "address(0)"
	}
	if strings.TrimSpace(owner) == "" {
		owner = "address(this)"
	}
	if strings.TrimSpace(spender) == "" {
		spender = "address(0xBEEF)"
	}
	return fmt.Sprintf(`// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";

interface IERC2612 {
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external;
    function nonces(address owner) external view returns (uint256);
    function DOMAIN_SEPARATOR() external view returns (bytes32);
    function balanceOf(address) external view returns (uint256);
}

contract PermitReplayTest is Test {
    IERC2612 internal constant token = IERC2612(%s);
    address internal constant owner = %s;
    address internal constant spender = %s;

    function setUp() public {
        vm.createSelectFork(vm.envString("RPC_URL"));
    }

    function testPermitReplayReverts() public {
        uint256 deadline = block.timestamp + 1 hours;
        uint256 nonce = token.nonces(owner);
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01", token.DOMAIN_SEPARATOR(),
            keccak256(abi.encode(keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"), owner, spender, 1 ether, nonce, deadline))
        ));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(uint256(keccak256("owner-pk")), digest);
        token.permit(owner, spender, 1 ether, deadline, v, r, s);
        vm.expectRevert();
        token.permit(owner, spender, 1 ether, deadline, v, r, s);
        assertEq(token.nonces(owner), nonce + 1, "nonce should advance");
    }
}
`, tokenAddress, owner, spender)
}
