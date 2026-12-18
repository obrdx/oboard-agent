package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/OboardProject/oboard-agent/internal/model"
)

type deploymentStepResult struct {
	Key        string `json:"key"`
	Label      string `json:"label"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Result     any    `json:"result,omitempty"`
}

// maxDeploymentWARPRequests bounds the WARP plans one deployment payload
// may carry. Real fleets stay far below it; the cap keeps every derived
// allocation provably bounded.
const maxDeploymentWARPRequests = 256

func (r *Runner) executeDeploymentTask(payload model.DeploymentTaskPayload) (string, string) {
	r.deploymentMu.Lock()
	defer r.deploymentMu.Unlock()
	if len(payload.WARPRequests) > maxDeploymentWARPRequests {
		return "failed", jsonResult("deployment payload carries too many WARP requests")
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "failed", jsonResult("encode deployment version state: " + err.Error())
	}
	verdict, applied, err := r.checkAppliedVersion(model.AgentTaskTypeApplyDeployment, payload.Version, payloadBytes)
	if err != nil {
		return "failed", jsonMap(map[string]any{"message": "deployment rejected", "version": payload.Version, "error": err.Error()})
	}
	// A newer configuration already runs here, so this payload describes a past
	// intent. Skipping is the correct outcome and must be reported as success:
	// the Controller reconciles from the applied version reported back.
	if verdict == appliedVersionSuperseded {
		return "succeeded", jsonMap(supersededVersionResult(model.AgentTaskTypeApplyDeployment, payload.Version, applied))
	}
	ctx := context.Background()
	// The replay response reports every step as already applied from local
	// version state alone. That is only truthful while the running kernel still
	// serves the recorded configuration, so a drifted kernel gets the full
	// deployment instead, which restarts it.
	if verdict == appliedVersionReplay && !payload.ForceRefresh && r.coreRuntimeConverged(ctx) {
		if strings.TrimSpace(payload.Config.Config) != "" {
			if err := r.applyConfigAuthorization(ctx, []byte(payload.Config.Config)); err != nil {
				return "failed", jsonResult("authorization reconciliation failed: " + err.Error())
			}
		}
		return r.deploymentReplayResponse(payload)
	}
	steps := make([]deploymentStepResult, 0, 15+len(payload.WARPRequests))
	criticalFailures := 0
	warnings := 0

	add := func(key, label string, critical bool, started time.Time, result any, err error, skipped bool, message string) {
		step := deploymentStepResult{Key: key, Label: label, Status: "succeeded", Message: message, DurationMS: time.Since(started).Milliseconds(), Result: result}
		if skipped {
			step.Status = "skipped"
		} else if err != nil {
			step.Error = err.Error()
			if critical {
				step.Status = "failed"
				criticalFailures++
			} else {
				step.Status = "warning"
				warnings++
			}
		}
		steps = append(steps, step)
	}

	prevCoreConfig, hadPrevCoreConfig := r.readOptionalDeploymentState(singBoxConfigFile)
	prevForwards, hadPrevForwards := r.readOptionalDeploymentState(portForwardsCurrent)
	prevTunnels, hadPrevTunnels := r.readOptionalDeploymentState(tunnelsCurrent)
	prevSSHInbounds, hadPrevSSHInbounds := r.readOptionalDeploymentState(sshInboundsCurrent)

	var (
		tunnelsMutated     bool
		configMutated      bool
		forwardsMutated    bool
		sshInboundsMutated bool
	)

	failWithRollback := func() (string, string) {
		if !tunnelsMutated && !configMutated && !forwardsMutated && !sshInboundsMutated {
			return deploymentTaskResponse(payload.Version, steps, criticalFailures, warnings, false, "")
		}
		rbStarted := time.Now()
		rbSummary := map[string]any{}
		var rbErrors []string
		// Stop newly opened SSH and port-forward listeners before restoring
		// previous core config so reverse port handoffs never collide.
		if sshInboundsMutated && configMutated {
			r.stopActiveSSHInboundsForRollback()
		}
		if forwardsMutated && configMutated {
			if err := r.stopActiveForwardsForRollback(); err != nil {
				rbErrors = append(rbErrors, "stop new forwards: "+err.Error())
			}
		}
		if configMutated {
			info, err := r.restoreCoreConfigSnapshot(ctx, prevCoreConfig, hadPrevCoreConfig)
			rbSummary["config"] = info
			if err != nil {
				rbErrors = append(rbErrors, "config: "+err.Error())
			}
		}
		if forwardsMutated {
			if err := r.restoreForwardsSnapshot(prevForwards, hadPrevForwards); err != nil {
				rbSummary["port_forwards"] = err.Error()
				rbErrors = append(rbErrors, "port_forwards: "+err.Error())
			} else {
				rbSummary["port_forwards"] = "restored"
			}
		}
		if sshInboundsMutated {
			if err := r.restoreSSHInboundsSnapshot(prevSSHInbounds, hadPrevSSHInbounds); err != nil {
				rbSummary["ssh_inbounds"] = err.Error()
				rbErrors = append(rbErrors, "ssh_inbounds: "+err.Error())
			} else {
				rbSummary["ssh_inbounds"] = "restored"
			}
		}
		if tunnelsMutated {
			if err := r.restoreTunnelsSnapshot(prevTunnels, hadPrevTunnels); err != nil {
				rbSummary["tunnels"] = err.Error()
				rbErrors = append(rbErrors, "tunnels: "+err.Error())
			} else {
				rbSummary["tunnels"] = "restored"
			}
		}
		if len(rbErrors) > 0 {
			rbErr := strings.Join(rbErrors, "; ")
			steps = append(steps, deploymentStepResult{
				Key: "rollback", Label: "回滚已变更配置", Status: "failed",
				Error: rbErr, DurationMS: time.Since(rbStarted).Milliseconds(), Result: rbSummary,
			})
			return deploymentTaskResponse(payload.Version, steps, criticalFailures, warnings, false, rbErr)
		}
		steps = append(steps, deploymentStepResult{
			Key: "rollback", Label: "回滚已变更配置", Status: "succeeded",
			Message: "已回滚本次部署已变更的组件，保留原有路由", DurationMS: time.Since(rbStarted).Milliseconds(), Result: rbSummary,
		})
		return deploymentTaskResponse(payload.Version, steps, criticalFailures, warnings, true, "")
	}

	if payload.ForceRefresh {
		r.resetRuntimeDesiredStateCaches()
		payload.ConfigChanged = true
	}

	hasDesiredTunnels := len(payload.Tunnels.Tunnels) > 0
	if hasDesiredTunnels {
		started := time.Now()
		preflightResult, preflightErr := r.preflightTunnels(payload.Tunnels.Tunnels)
		add("tunnel_preflight", "检查隧道前置条件", true, started, preflightResult, preflightErr, false, "隧道前置条件已满足")
		if preflightErr != nil {
			return failWithRollback()
		}
	}

	controllerConfig := payload.Config.Config
	started := time.Now()
	resolvedConfig, assetsChanged, assetErr := r.syncManagedAssets(ctx, payload.Config.Assets, payload.Config.Config)
	add("managed_assets", "同步受管资产", true, started, map[string]any{"requested": len(payload.Config.Assets), "changed": assetsChanged}, assetErr, len(payload.Config.Assets) == 0 && assetErr == nil, "受管资产已就绪")
	if assetErr != nil {
		return failWithRollback()
	}
	payload.Config.Config = resolvedConfig
	if assetsChanged {
		payload.ConfigChanged = true
	}

	warpReports := make(map[int64]model.WARPConfigReport, len(payload.WARPRequests))
	warpBindings := map[int64]warpRegistrationBinding{}
	if len(payload.WARPRequests) > 0 {
		warpBindings, err = deriveWARPRegistrationBindings(payload.Config.Config)
		if err != nil {
			add("warp_config", "准备 WARP 出口", true, time.Now(), nil, err, false, "WARP 出口绑定已检查")
			return failWithRollback()
		}
	}
	for _, plan := range payload.WARPRequests {
		started := time.Now()
		report := r.requestWARPConfig(ctx, plan, warpBindings[plan.ProfileID])
		var err error
		if report.Status != model.WARPStatusReady {
			err = fmt.Errorf("%s", report.Error)
			if report.Error == "" {
				err = fmt.Errorf("WARP 配置申请失败")
			}
		}
		add(fmt.Sprintf("warp_%d", plan.ProfileID), "准备 WARP", true, started, reportToMap(report), err, false, "WARP 配置已准备")
		if err != nil {
			return failWithRollback()
		}
		warpReports[plan.ProfileID] = report
	}
	if len(payload.WARPRequests) > 0 {
		payload.Config.Config, err = resolveDeploymentWARPConfig(payload.Config.Config, payload.WARPRequests, warpReports)
		if err != nil {
			add("warp_config", "写入 WARP 出口", true, time.Now(), nil, err, false, "WARP 出口已写入")
			return failWithRollback()
		}
		controllerConfig, err = resolveDeploymentWARPConfig(controllerConfig, payload.WARPRequests, warpReports)
		if err != nil {
			add("warp_config", "写入 WARP 出口", true, time.Now(), nil, err, false, "WARP 出口已写入")
			return failWithRollback()
		}
	}
	effectiveConfigSHA256, hashErr := canonicalConfigSHA256(controllerConfig)
	if hashErr != nil && strings.TrimSpace(controllerConfig) != "" {
		add("config_digest", "校验配置摘要", true, time.Now(), nil, hashErr, false, "配置摘要已生成")
		return failWithRollback()
	}

	if payload.TimeCheck != nil {
		started := time.Now()
		result, err := r.runTimeCheckTask(ctx, *payload.TimeCheck)
		add("time_check", "检测时间", false, started, result, err, false, "系统时间已检查")
	}

	if hasDesiredTunnels {
		started = time.Now()
		tunnelResult, tunnelErr := r.applyTunnels(payload.Tunnels)
		add("tunnels", "准备隧道", true, started, tunnelResult, tunnelErr, tunnelResult.Unchanged, "隧道已准备")
		if !tunnelResult.Unchanged {
			tunnelsMutated = true
		}
		if tunnelErr != nil {
			return failWithRollback()
		}
		started = time.Now()
		verifyResult, verifyErr := r.verifyTunnelsReady(payload.Tunnels, !tunnelResult.Unchanged)
		add("tunnel_verify", "验证隧道握手、路由与对端服务", true, started, verifyResult, verifyErr, false, "隧道连通性已验证")
		if verifyErr != nil {
			return failWithRollback()
		}
	}

	started = time.Now()
	var (
		result    any
		configErr error
		unchanged bool
	)
	if strings.TrimSpace(payload.Config.Config) == "" {
		result = map[string]any{"reason": "config_not_in_payload"}
		unchanged = !payload.ConfigChanged
		if payload.ConfigChanged {
			configErr = errors.New("deployment marked core config changed but did not include a config")
		}
	} else {
		if strings.TrimSpace(payload.Config.Config) != "" {
			configMutated = true
		}
		applyResult, err := r.applyCoreConfigWithSSH(payload.Version, payload.Config.Config, payload.ForceRefresh, &payload.SSHInbounds)
		applyResult["effective_config_sha256"] = effectiveConfigSHA256
		result, configErr = applyResult, err
		unchanged, _ = applyResult["unchanged"].(bool)
	}
	add("config", "应用核心配置", true, started, result, configErr, unchanged, "核心配置已应用")
	coreResult, _ := result.(map[string]any)
	if configErr == nil && unchanged {
		configMutated = false
	}
	if handoff, _ := coreResult["forward_handoff"].(bool); handoff {
		forwardsMutated = true
	}
	if committed, ok := coreResult["ssh_inbounds"].(sshInboundApplyResult); ok && !committed.Unchanged {
		sshInboundsMutated = true
	}
	if configErr != nil {
		return failWithRollback()
	}

	cleanupStarted := time.Now()
	cleanupErr := r.cleanupManagedAssets(payload.Config.Assets)
	add("managed_asset_cleanup", "清理受管资产", true, cleanupStarted, nil, cleanupErr, false, "未引用资产已清理")
	if cleanupErr != nil {
		return failWithRollback()
	}

	started = time.Now()
	forwardsMutatedBefore := forwardsMutated
	forwardsMutated = true
	forwardResult, forwardErr := r.applyPortForwards(payload.PortForwards)
	add("port_forwards", "应用端口转发", true, started, forwardResult, forwardErr, forwardResult.Unchanged, "端口转发已应用")
	if forwardErr != nil {
		return failWithRollback()
	}
	if forwardResult.Unchanged {
		forwardsMutated = forwardsMutatedBefore
	}

	if payload.InboundProbe != nil {
		started = time.Now()
		result, err := r.runInboundProbeTask(ctx, *payload.InboundProbe)
		add("inbound_probe", "检查入口监听", false, started, result, err, false, "入口监听已检查")
	}

	if payload.PortForwardProbe != nil {
		started = time.Now()
		result, err := r.runForwardProbeTask(ctx, payload.PortForwardProbe.Rules, "deployment")
		add("port_forward_probe", "检查端口转发", false, started, result, err, false, "端口转发已检查")
	}

	if !hasDesiredTunnels {
		started = time.Now()
		tunnelResult, tunnelErr := r.applyTunnels(payload.Tunnels)
		add("tunnels", "应用隧道", true, started, tunnelResult, tunnelErr, tunnelResult.Unchanged, "隧道已应用")
		if !tunnelResult.Unchanged {
			tunnelsMutated = true
		}
		if tunnelErr != nil {
			return failWithRollback()
		}
	}

	started = time.Now()
	var sshInboundResult sshInboundApplyResult
	var sshInboundErr error
	if committed, ok := coreResult["ssh_inbounds"].(sshInboundApplyResult); ok {
		sshInboundResult = committed
	} else {
		sshInboundsMutated = true
		sshInboundResult, sshInboundErr = r.applySSHInbounds(payload.SSHInbounds)
		if sshInboundErr == nil && sshInboundResult.Unchanged {
			sshInboundsMutated = false
		}
	}
	add("ssh_inbounds", "应用 SSH 入站", true, started, sshInboundResult, sshInboundErr, sshInboundResult.Unchanged, "受限 SSH 入站已应用")
	if sshInboundErr != nil {
		return failWithRollback()
	}

	if payload.DNSBenchmark != nil {
		started = time.Now()
		result, err := r.runDNSBenchmarkTask(ctx, *payload.DNSBenchmark, true)
		skipped, _ := result["skipped"].(bool)
		add("dns_benchmark", "检测 DNS", false, started, result, err, skipped, "DNS 检测已完成")
	}

	if payload.MTUDetection != nil {
		started = time.Now()
		result, err := r.runMTUDetectionTask(ctx, *payload.MTUDetection)
		add("mtu_detection", "检测 MTU", false, started, result, err, false, "MTU 检测已完成")
	}

	if criticalFailures == 0 {
		if err := r.persistAppliedVersion(model.AgentTaskTypeApplyDeployment, payload.Version, payloadBytes); err != nil {
			add("version_state", "记录部署版本", true, time.Now(), nil, err, false, "部署版本已记录")
			return failWithRollback()
		}
	}
	if criticalFailures == 0 && payload.ExternalEgressProbe != nil {
		started = time.Now()
		result, err := r.runExternalEgressProbeTask(ctx, *payload.ExternalEgressProbe)
		add("external_egress_probe", "识别第三方出口地区", false, started, result, err, false, "第三方出口地区已检查")
	}

	return deploymentTaskResponse(payload.Version, steps, criticalFailures, warnings, false, "")
}

func (r *Runner) readOptionalDeploymentState(logical string) ([]byte, bool) {
	b, err := r.stateRead(logical)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false
		}
		return nil, false
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, false
	}
	return b, true
}

func deploymentTaskResponse(version int64, steps []deploymentStepResult, criticalFailures, warnings int, rolledBack bool, rollbackErr string) (string, string) {
	succeeded, skipped := 0, 0
	firstError := ""
	for _, step := range steps {
		switch step.Status {
		case "succeeded":
			succeeded++
		case "skipped":
			skipped++
		case "failed":
			if firstError == "" && step.Key != "rollback" && strings.TrimSpace(step.Error) != "" {
				firstError = strings.TrimSpace(step.Error)
			}
		}
	}
	message := "部署已完成"
	status := "succeeded"
	if criticalFailures > 0 {
		if strings.TrimSpace(rollbackErr) != "" {
			status = "rollback_failed"
			message = fmt.Sprintf("部署失败且回滚失败：%s", strings.TrimSpace(rollbackErr))
		} else if rolledBack {
			status = "failed"
			message = fmt.Sprintf("部署失败（已回滚）：%d 个关键步骤未完成", criticalFailures)
		} else {
			status = "failed"
			message = fmt.Sprintf("部署失败：%d 个关键步骤未完成", criticalFailures)
		}
	} else if warnings > 0 {
		message = fmt.Sprintf("部署已完成，%d 个检查项需要关注", warnings)
	}
	payload := map[string]any{
		"message": message, "version": version,
		"summary": map[string]int{
			"total": len(steps), "succeeded": succeeded, "skipped": skipped,
			"warnings": warnings, "failed": criticalFailures,
		},
		"steps": steps,
	}
	if firstError != "" {
		payload["error"] = firstError
	}
	if rolledBack {
		payload["rolled_back"] = true
	}
	if strings.TrimSpace(rollbackErr) != "" {
		payload["rolled_back"] = false
		payload["rollback_error"] = strings.TrimSpace(rollbackErr)
	}
	return status, jsonMap(payload)
}

func resolveDeploymentWARPConfig(config string, plans []model.WARPRequestPlan, reports map[int64]model.WARPConfigReport) (string, error) {
	if len(plans) == 0 {
		return config, nil
	}
	if strings.TrimSpace(config) == "" {
		return "", errors.New("WARP deployment requires a core config")
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(config), &root); err != nil {
		return "", fmt.Errorf("decode core config for WARP: %w", err)
	}
	endpoints, _ := root["endpoints"].([]any)
	for _, plan := range plans {
		tag := strings.TrimSpace(plan.OutboundTag)
		if tag == "" {
			return "", fmt.Errorf("WARP profile %d is missing outbound_tag", plan.ProfileID)
		}
		report, ok := reports[plan.ProfileID]
		if !ok || report.Status != model.WARPStatusReady || strings.TrimSpace(report.ConfigJSON) == "" {
			return "", fmt.Errorf("WARP profile %d is not ready", plan.ProfileID)
		}
		var endpoint map[string]any
		if err := json.Unmarshal([]byte(report.ConfigJSON), &endpoint); err != nil {
			return "", fmt.Errorf("decode WARP profile %d: %w", plan.ProfileID, err)
		}
		if !strings.EqualFold(strings.TrimSpace(fmt.Sprint(endpoint["type"])), "wireguard") {
			return "", fmt.Errorf("WARP profile %d is not a WireGuard endpoint", plan.ProfileID)
		}
		normalizeWARPDomainResolver(endpoint, plan)
		baseFound := false
		for index, raw := range endpoints {
			placeholder, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			placeholderTag := strings.TrimSpace(fmt.Sprint(placeholder["tag"]))
			placeholderProfileID := int64FromAny(placeholder["_oboard_warp_pending"])
			if placeholderTag == tag {
				baseFound = true
				if placeholderProfileID != plan.ProfileID {
					return "", fmt.Errorf("WARP outbound tag %q already exists", tag)
				}
			}
			if placeholderProfileID != plan.ProfileID {
				continue
			}
			resolvedEndpoint := make(map[string]any)
			for key, value := range endpoint {
				resolvedEndpoint[key] = value
			}
			resolvedEndpoint["tag"] = placeholderTag
			if value, exists := placeholder["domain_resolver"]; exists {
				resolvedEndpoint["domain_resolver"] = value
			}
			// Preserve deployment-time dial bindings. Prefer explicit underlay
			// fields (bind_interface, inet* ) when present; fallback to legacy
			// detour style so old Controller still works.
			if hasUnderlayDialFields(placeholder) {
				for _, key := range []string{"bind_interface", "inet4_bind_address", "inet6_bind_address"} {
					if value, exists := placeholder[key]; exists {
						resolvedEndpoint[key] = value
					} else {
						delete(resolvedEndpoint, key)
					}
				}
				delete(resolvedEndpoint, "detour")
			} else if value, exists := placeholder["bind_interface"]; exists {
				delete(resolvedEndpoint, "detour")
				delete(resolvedEndpoint, "inet4_bind_address")
				delete(resolvedEndpoint, "inet6_bind_address")
				resolvedEndpoint["bind_interface"] = value
			} else if value, exists := placeholder["detour"]; exists {
				delete(resolvedEndpoint, "bind_interface")
				delete(resolvedEndpoint, "inet4_bind_address")
				delete(resolvedEndpoint, "inet6_bind_address")
				resolvedEndpoint["detour"] = value
			}
			endpoints[index] = resolvedEndpoint
		}
		if !baseFound {
			endpoint["tag"] = tag
			endpoints = append(endpoints, endpoint)
		}
	}
	root["endpoints"] = endpoints
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func hasUnderlayDialFields(m map[string]any) bool {
	if m == nil {
		return false
	}
	for _, key := range []string{"inet4_bind_address", "inet6_bind_address"} {
		if _, ok := m[key]; ok {
			return true
		}
	}
	// bind_interface alone is not sufficient to know it's underlay style,
	// but if accompanied by inet* we treat it as underlay. Keep old logic
	// for plain bind_interface.
	return false
}

func canonicalConfigSHA256(config string) (string, error) {
	if strings.TrimSpace(config) == "" {
		return "", nil
	}
	var value any
	if err := json.Unmarshal([]byte(config), &value); err != nil {
		return "", err
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(canonical)), nil
}

func int64FromAny(value any) int64 {
	switch number := value.(type) {
	case float64:
		return int64(number)
	case int64:
		return number
	case int:
		return int64(number)
	default:
		return 0
	}
}

func (r *Runner) deploymentReplayResponse(payload model.DeploymentTaskPayload) (string, string) {
	if len(payload.WARPRequests) > maxDeploymentWARPRequests {
		return "failed", jsonResult("deployment payload carries too many WARP requests")
	}
	reports := make(map[int64]model.WARPConfigReport, len(payload.WARPRequests))
	steps := make([]deploymentStepResult, 0, len(payload.WARPRequests)+3)
	for _, plan := range payload.WARPRequests {
		report, err := r.loadPersistedWARPConfig(plan)
		if err != nil {
			steps = append(steps, deploymentStepResult{Key: fmt.Sprintf("warp_%d", plan.ProfileID), Label: "准备 WARP", Status: "failed", Error: "已应用版本缺少本地 WARP 状态"})
			return deploymentTaskResponse(payload.Version, steps, 1, 0, false, "")
		}
		reports[plan.ProfileID] = report
		steps = append(steps, deploymentStepResult{Key: fmt.Sprintf("warp_%d", plan.ProfileID), Label: "准备 WARP", Status: "succeeded", Message: "WARP 配置已恢复", Result: reportToMap(report)})
	}
	resolved, err := resolveDeploymentWARPConfig(payload.Config.Config, payload.WARPRequests, reports)
	if err != nil {
		steps = append(steps, deploymentStepResult{Key: "config", Label: "应用核心配置", Status: "failed", Error: err.Error()})
		return deploymentTaskResponse(payload.Version, steps, 1, 0, false, "")
	}
	digest, err := canonicalConfigSHA256(resolved)
	if err != nil {
		steps = append(steps, deploymentStepResult{Key: "config", Label: "应用核心配置", Status: "failed", Error: err.Error()})
		return deploymentTaskResponse(payload.Version, steps, 1, 0, false, "")
	}
	configResult := map[string]any{"idempotent_replay": true, "effective_config_sha256": digest}
	r.annotateActiveCoreRuntime(context.Background(), configResult)
	steps = append(steps, deploymentStepResult{Key: "config", Label: "应用核心配置", Status: "skipped", Message: "部署版本已应用", Result: configResult})
	sshResult, err := r.applySSHInbounds(payload.SSHInbounds)
	if err != nil {
		steps = append(steps, deploymentStepResult{Key: "ssh_inbounds", Label: "应用 SSH 入站", Status: "failed", Error: err.Error()})
		return deploymentTaskResponse(payload.Version, steps, 1, 0, false, "")
	}
	steps = append(steps, deploymentStepResult{Key: "ssh_inbounds", Label: "应用 SSH 入站", Status: "skipped", Message: "受限 SSH 入站已应用", Result: sshResult})
	warnings := 0
	if payload.ExternalEgressProbe != nil {
		result, probeErr := r.runExternalEgressProbeTask(context.Background(), *payload.ExternalEgressProbe)
		step := deploymentStepResult{Key: "external_egress_probe", Label: "识别第三方出口地区", Status: "succeeded", Message: "第三方出口地区已检查", Result: result}
		if probeErr != nil {
			step.Status = "warning"
			step.Error = probeErr.Error()
			warnings++
		}
		steps = append(steps, step)
	}
	return deploymentTaskResponse(payload.Version, steps, 0, warnings, false, "")
}
