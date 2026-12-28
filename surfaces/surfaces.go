// Package surfaces declares the specialized IoT, satellite, wireless, hardware
// and smart-contract surface workflows. Each workflow names its external tool
// dependencies, the target it expects, safe read-only probes and the structured
// evidence it produces. Active execution stays in the agent/runner layer.
package surfaces

import (
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

// Workflow declares one specialized surface toolchain.
type Workflow struct {
	Name         string   `json:"name"`
	Category     string   `json:"category"` // iot | satellite | wireless | hardware | smart-contract
	Dependencies []string `json:"dependencies"`
	TargetKind   string   `json:"target_kind"`
	SafeProbes   []string `json:"safe_probes"`
	Evidence     []string `json:"evidence"`
}

// Workflows returns the built-in surface workflows.
func Workflows() []Workflow {
	return []Workflow{
		{"iot-mqtt-enum", "iot", []string{"mosquitto_sub"}, "host:port", []string{"subscribe-wildcard-readonly", "banner"}, []string{"topics", "payload-samples", "auth-required"}},
		{"satellite-gnss", "satellite", nil, "host:port", []string{"readonly-status"}, []string{"constellation", "position", "protocol-version"}},
		{"wireless-wifi-recon", "wireless", []string{"iw", "nmcli"}, "interface", []string{"scan-readonly"}, []string{"ssids", "bssid", "channel", "security"}},
		{"wireless-bt-recon", "wireless", []string{"bluetoothctl"}, "adapter", []string{"scan-readonly"}, []string{"devices", "services"}},
		{"hardware-uart-console", "hardware", []string{"picocom"}, "device", []string{"logical-connect"}, []string{"banner", "boot-log"}},
		{"hardware-jtag-idcode", "hardware", []string{"openocd"}, "device", []string{"idcode-readonly"}, []string{"idcode", "chain"}},
		{"smart-contract-solana", "smart-contract", []string{"solana", "anchor"}, "program-id", []string{"account-readonly"}, []string{"owner", "data-len", "source-hash"}},
		{"smart-contract-evm", "smart-contract", []string{"cast", "forge"}, "address", []string{"eth-call-readonly"}, []string{"bytecode-hash", "storage-layout"}},
	}
}

// MissingDependencies returns dependency names not found on PATH.
func MissingDependencies(w Workflow) []string {
	var missing []string
	for _, d := range w.Dependencies {
		if _, err := exec.LookPath(d); err != nil {
			missing = append(missing, d)
		}
	}
	sort.Strings(missing)
	return missing
}

// Available reports whether the workflow can run on this host.
func Available(w Workflow) bool { return len(MissingDependencies(w)) == 0 }

// CommandPlan returns guarded, read-only command arguments for a workflow and
// target. It never executes anything.
func CommandPlan(w Workflow, target string) ([]string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("surfaces: target required")
	}
	switch w.Name {
	case "iot-mqtt-enum":
		return []string{"mosquitto_sub", "-h", target, "-t", "#", "-v", "-W", "5", "-C", "20"}, nil
	case "wireless-wifi-recon":
		return []string{"iw", "dev", target, "scan"}, nil
	case "wireless-bt-recon":
		return []string{"bluetoothctl", "--timeout", "10", "scan", "on"}, nil
	case "hardware-uart-console":
		return []string{"picocom", "-b", "115200", target}, nil
	case "hardware-jtag-idcode":
		return []string{"openocd", "-f", "interface/ftdi/ftdi.cfg", "-c", "init; scan_chain; shutdown"}, nil
	case "smart-contract-evm":
		return []string{"cast", "code", target}, nil
	case "smart-contract-solana":
		return []string{"solana", "account", target}, nil
	case "satellite-gnss":
		return []string{"echo", "readonly-status " + target}, nil
	default:
		return nil, fmt.Errorf("surfaces: unknown workflow %q", w.Name)
	}
}
