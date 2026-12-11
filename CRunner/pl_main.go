package main

import (
	"encoding/json"
	"fmt"
	"strings"

	adaptix "github.com/Adaptix-Framework/axc2/v2"
)

type PluginService struct{}

var (
	Ts        adaptix.Teamserver
	ModuleDir string
	ZigPath   string
)

func InitPlugin(ts any, moduleDir string, serviceConfig string) adaptix.PluginService {
	Ts = ts.(adaptix.Teamserver)
	ModuleDir = moduleDir

	ZigPath = "zig"
	for _, line := range strings.Split(serviceConfig, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "zig_path:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "zig_path:"))
			val = strings.Trim(val, `"'`)
			if val != "" {
				ZigPath = val
			}
		}
	}

	fmt.Printf("[CRunner] Initialized — zig=%s, module_dir=%s\n", ZigPath, ModuleDir)
	return &PluginService{}
}

func (p *PluginService) Call(operator string, function string, args string) {
	switch function {
	case "run_code":
		go handleRunCode(operator, args)
	case "list_agents":
		handleListAgents(operator)
	default:
		sendError(operator, fmt.Sprintf("unknown function: %s", function))
	}
}

func (p *PluginService) CallRPC(operator string, function string, args string) (string, error) {
	return "", fmt.Errorf("CallRPC not implemented")
}

// Helpers

func send(operator string, payload any) {
	j, _ := json.Marshal(payload)
	Ts.TsPluginServiceSendDataClient(operator, "CRunner", string(j))
}

func broadcast(payload any) {
	j, _ := json.Marshal(payload)
	Ts.TsPluginServiceSendDataAll("CRunner", string(j))
}

func sendError(operator string, msg string) {
	send(operator, map[string]string{"action": "error", "message": msg})
}
