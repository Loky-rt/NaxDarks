package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	adaptix "github.com/Adaptix-Framework/axc2/v2"
)

func handleRunCode(operator string, args string) {
	var req struct {
		Code    string `json:"code"`
		AgentId int64  `json:"agent_id"`
	}
	if err := json.Unmarshal([]byte(args), &req); err != nil {
		sendError(operator, "Invalid args: "+err.Error())
		return
	}

	if req.Code == "" {
		sendError(operator, "No code provided")
		return
	}
	if req.AgentId == 0 {
		sendError(operator, "No agent selected")
		return
	}

	// Verify agent exists
	agent, exists := Ts.TsAgentGetById(req.AgentId)
	if !exists {
		sendError(operator, fmt.Sprintf("Agent %d not found", req.AgentId))
		return
	}

	send(operator, map[string]any{
		"action":  "status",
		"message": fmt.Sprintf("Compiling for agent %s (%s)...", agent.Computer, agent.Username),
	})

	// Create temp files
	uid := fmt.Sprintf("crunner_%d_%d", req.AgentId, time.Now().UnixNano())
	srcPath := filepath.Join(os.TempDir(), uid+".c")
	outPath := filepath.Join(os.TempDir(), uid+".rv64")
	ldPath := filepath.Join(ModuleDir, "guest.ld")

	// Write source
	if err := os.WriteFile(srcPath, []byte(req.Code), 0600); err != nil {
		sendError(operator, "Failed to write source: "+err.Error())
		return
	}
	defer os.Remove(srcPath)
	defer os.Remove(outPath)

	// Compile with zig cc
	cmdArgs := []string{
		"cc",
		"-target", "riscv64-linux-musl",
		"-static",
		"-Os",
		"-mcpu=generic_rv64+m+a",
		"-mcmodel=medany",
		"-T", ldPath,
		srcPath,
		"-o", outPath,
	}

	cmd := exec.Command(ZigPath, cmdArgs...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		errMsg := strings.TrimSpace(string(output))
		if errMsg == "" {
			errMsg = err.Error()
		}
		send(operator, map[string]any{
			"action":  "compile_error",
			"message": errMsg,
		})
		fmt.Printf("[CRunner] Compile error for %s: %s\n", operator, errMsg)
		return
	}

	// Check output exists and get size
	info, err := os.Stat(outPath)
	if err != nil {
		sendError(operator, "Compiled binary not found: "+err.Error())
		return
	}

	send(operator, map[string]any{
		"action":  "status",
		"message": fmt.Sprintf("Compiled OK (%s) — sending to agent...", adaptix.FormatByteSize(int(info.Size()))),
	})

	// Execute bof_rv on the target agent
	cmdline := fmt.Sprintf("bof_rv %s", outPath)
	taskId, _, err := Ts.TsAxScriptParseAndExecuteResult(req.AgentId, operator, cmdline)
	if err != nil {
		sendError(operator, "Failed to execute: "+err.Error())
		fmt.Printf("[CRunner] Execute error for %s on agent %d: %v\n", operator, req.AgentId, err)
		return
	}

	// Increment run count for this agent
	incrementRunCount(req.AgentId)

	send(operator, map[string]any{
		"action":   "executed",
		"message":  fmt.Sprintf("Code sent to %s — Task #%d", agent.Computer, taskId),
		"task_id":  taskId,
		"agent_id": req.AgentId,
	})

	broadcast(map[string]any{
		"action":   "execution_log",
		"operator": operator,
		"agent_id": req.AgentId,
		"computer": agent.Computer,
		"username": agent.Username,
		"size":     info.Size(),
		"task_id":  taskId,
		"time":     time.Now().Unix(),
	})

	fmt.Printf("[CRunner] %s executed C code on agent %d (%s) — task #%d, %s\n",
		operator, req.AgentId, agent.Computer, taskId, adaptix.FormatByteSize(int(info.Size())))
}

func handleListAgents(operator string) {
	agentsJSON, err := Ts.TsAgentList()
	if err != nil {
		sendError(operator, "Failed to list agents: "+err.Error())
		return
	}

	var agents []map[string]any
	if err := json.Unmarshal([]byte(agentsJSON), &agents); err != nil {
		send(operator, map[string]any{
			"action": "agents_list",
			"agents": []any{},
		})
		return
	}

	type agentInfo struct {
		Id       int64  `json:"id"`
		Name     string `json:"name"`
		Computer string `json:"computer"`
		Username string `json:"username"`
		Os       int    `json:"os"`
		OsDesc   string `json:"os_desc"`
		Arch     string `json:"arch"`
		Pid      string `json:"pid"`
		Runs     int    `json:"runs"`
	}

	filtered := make([]agentInfo, 0, len(agents))
	for _, a := range agents {
		info := agentInfo{}

		if v, ok := adaptix.CoerceFloat64(a["a_id"]); ok {
			info.Id = int64(v)
		}
		if v, ok := a["a_name"].(string); ok {
			info.Name = v
		}
		if v, ok := a["a_computer"].(string); ok {
			info.Computer = v
		}
		if v, ok := a["a_username"].(string); ok {
			info.Username = v
		}
		if v, ok := adaptix.CoerceFloat64(a["a_os"]); ok {
			info.Os = int(v)
		}
		if v, ok := a["a_os_desc"].(string); ok {
			info.OsDesc = v
		}
		if v, ok := a["a_arch"].(string); ok {
			info.Arch = v
		}
		if v, ok := a["a_pid"].(string); ok {
			info.Pid = v
		}

		info.Runs = getRunCount(info.Id)
		filtered = append(filtered, info)
	}

	send(operator, map[string]any{
		"action": "agents_list",
		"agents": filtered,
	})
}

// Run count persistence

func incrementRunCount(agentId int64) {
	key := fmt.Sprintf("runs:%d", agentId)
	count := 0

	data, err := Ts.TsExtenderDataLoad("CRunner", key)
	if err == nil {
		_ = json.Unmarshal(data, &count)
	}

	count++
	newData, _ := json.Marshal(count)
	_ = Ts.TsExtenderDataSave("CRunner", key, newData)
}

func getRunCount(agentId int64) int {
	key := fmt.Sprintf("runs:%d", agentId)
	data, err := Ts.TsExtenderDataLoad("CRunner", key)
	if err != nil {
		return 0
	}
	var count int
	if err := json.Unmarshal(data, &count); err != nil {
		return 0
	}
	return count
}
