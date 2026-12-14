package main

import (
	"bytes"
	"encoding/json"
	"time"
)

/* ========= [ Per-agent profile overrides ] ========= */

const extenderNameProfiles = "nax_profiles"

// loadProfileOverrides reads all persisted profile overrides from the
// teamserver's TsExtenderData store and populates the agentProfiles map.
func (s *httpServer) loadProfileOverrides() {
	if s.ts == nil {
		return
	}
	keys, err := s.ts.TsExtenderDataKeys(extenderNameProfiles)
	if err != nil || len(keys) == 0 {
		return
	}
	for _, agentID := range keys {
		s.loadProfileFromStore(agentID)
	}
	s.rebuildBeaconIDHeaders()
}

// loadProfileFromStore reads a single agent's profile override from the store.
// Returns true if the profile was new or changed.
func (s *httpServer) loadProfileFromStore(agentID string) bool {
	if s.ts == nil {
		return false
	}
	raw, err := s.ts.TsExtenderDataLoad(extenderNameProfiles, agentID)
	if err != nil || len(raw) == 0 {
		return false
	}
	if prev, ok := s.profileStoreRaw.Load(agentID); ok && bytes.Equal(prev.([]byte), raw) {
		return false
	}
	s.profileStoreRaw.Store(agentID, raw)
	var wrapper struct {
		BeaconIdHeader string         `json:"beacon_id_header"`
		Profile        map[string]any `json:"profile"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		naxListenerLogErr("loadProfileFromStore: parse agent %s: %v", agentID, err)
		return false
	}
	if wrapper.Profile == nil {
		return false
	}
	profCfg := parseProfileFromStoreEntry(wrapper.Profile, wrapper.BeaconIdHeader)
	if existing, ok := s.agentProfiles.Load(agentID); ok {
		s.agentPrevProfiles.Store(agentID, existing)
		naxListenerLogOk("updated profile override for agent %s (beacon_id_header=%s), previous preserved", agentID, profCfg.BeaconIdHeader)
	} else {
		naxListenerLogOk("loaded profile override for agent %s (beacon_id_header=%s)", agentID, profCfg.BeaconIdHeader)
	}
	s.agentProfiles.Store(agentID, profCfg)
	return true
}

// parseProfileFromStoreEntry builds a ProfileConfig from the stored JSON.
func parseProfileFromStoreEntry(raw map[string]any, beaconHdr string) *ProfileConfig {
	jsonBytes, err := json.Marshal(raw)
	if err != nil {
		return &ProfileConfig{}
	}
	var profMap map[string]any
	if err := json.Unmarshal(jsonBytes, &profMap); err != nil {
		return &ProfileConfig{}
	}
	p := &ProfileConfig{
		Rotation: "sequential",
		Error: ServerError{
			Status:  404,
			Body:    "<!DOCTYPE html>\n<html><body><h1>404</h1></body></html>\n",
			Headers: map[string]string{"Content-Type": "text/html"},
		},
	}
	if ua, ok := profMap["UserAgent"].(string); ok {
		p.UserAgent = ua
	}
	if bh, ok := profMap["BeaconIdHeader"].(string); ok {
		p.BeaconIdHeader = bh
	}
	if beaconHdr != "" {
		p.BeaconIdHeader = beaconHdr
	}
	if rot, ok := profMap["Rotation"].(string); ok {
		p.Rotation = rot
	}
	if hosts, ok := profMap["Hosts"].([]any); ok {
		for _, h := range hosts {
			if s, ok := h.(string); ok {
				p.Hosts = append(p.Hosts, s)
			}
		}
	}
	if errMap, ok := profMap["Error"].(map[string]any); ok {
		if st, ok := errMap["Status"].(float64); ok {
			p.Error.Status = int(st)
		}
		if body, ok := errMap["Body"].(string); ok {
			p.Error.Body = body
		}
		if hdrs, ok := errMap["Headers"].(map[string]any); ok {
			p.Error.Headers = map[string]string{}
			for k, v := range hdrs {
				if s, ok := v.(string); ok {
					p.Error.Headers[k] = s
				}
			}
		}
	}
	parseHTTPTransactionFromStore(profMap, "Get", &p.Get, false)
	parseHTTPTransactionFromStore(profMap, "Post", &p.Post, true)
	return p
}

func parseHTTPTransactionFromStore(profMap map[string]any, key string, tx *HTTPTransaction, isPost bool) {
	raw, ok := profMap[key].(map[string]any)
	if !ok {
		return
	}
	if uris, ok := raw["URIs"].([]any); ok {
		for _, u := range uris {
			if s, ok := u.(string); ok {
				tx.URIs = append(tx.URIs, s)
			}
		}
	}
	if hdrs, ok := raw["ClientHeaders"].(map[string]any); ok {
		tx.ClientHeaders = map[string]string{}
		for k, v := range hdrs {
			if s, ok := v.(string); ok {
				tx.ClientHeaders[k] = s
			}
		}
	}
	if params, ok := raw["ClientParams"].(map[string]any); ok {
		tx.ClientParams = map[string]string{}
		for k, v := range params {
			if s, ok := v.(string); ok {
				tx.ClientParams[k] = s
			}
		}
	}
	if meta, ok := raw["ClientMeta"].(map[string]any); ok {
		tx.ClientMeta = parseOutputConfigFromStore(meta)
	}
	if isPost {
		if out, ok := raw["ClientOutput"].(map[string]any); ok {
			cfg := parseOutputConfigFromStore(out)
			tx.ClientOutput = &cfg
		}
	}
	if shdrs, ok := raw["ServerHeaders"].(map[string]any); ok {
		tx.ServerHeaders = map[string]string{}
		for k, v := range shdrs {
			if s, ok := v.(string); ok {
				tx.ServerHeaders[k] = s
			}
		}
	}
	if sout, ok := raw["ServerOutput"].(map[string]any); ok {
		tx.ServerOutput = parseOutputConfigFromStore(sout)
	}
}

func parseOutputConfigFromStore(raw map[string]any) OutputConfig {
	cfg := OutputConfig{}
	if f, ok := raw["Format"].(string); ok {
		cfg.Format = f
	}
	if m, ok := raw["Mask"].(bool); ok {
		cfg.Mask = m
	}
	if p, ok := raw["Placement"].(string); ok {
		cfg.Placement = p
	}
	if n, ok := raw["Name"].(string); ok {
		cfg.Name = n
	}
	if pre, ok := raw["Prepend"].(string); ok {
		cfg.Prepend = pre
	}
	if app, ok := raw["Append"].(string); ok {
		cfg.Append = app
	}
	if er, ok := raw["EmptyResp"].(string); ok {
		cfg.EmptyResp = er
	}
	return cfg
}

// rebuildBeaconIDHeaders builds the deduped list of all known beacon ID headers
// (default + pre-profile + current overrides + previous overrides).
func (s *httpServer) rebuildBeaconIDHeaders() {
	// Always include: the listener's default header, the pre-profile header
	// (so new agents can always REGISTER), and X-Beacon-Id as bootstrap fallback.
	seen := map[string]bool{s.hbHeader: true}
	headers := []string{s.hbHeader}
	if s.preBeaconHdr != "" && !seen[s.preBeaconHdr] {
		seen[s.preBeaconHdr] = true
		headers = append(headers, s.preBeaconHdr)
	}
	if !seen["X-Beacon-Id"] {
		seen["X-Beacon-Id"] = true
		headers = append(headers, "X-Beacon-Id")
	}
	addFrom := func(_, v any) bool {
		p := v.(*ProfileConfig)
		hdr := p.BeaconIdHeader
		if hdr == "" {
			hdr = "X-Beacon-Id"
		}
		if !seen[hdr] {
			seen[hdr] = true
			headers = append(headers, hdr)
		}
		return true
	}
	s.agentProfiles.Range(addFrom)
	s.agentPrevProfiles.Range(addFrom)
	s.beaconIDHeaders = headers
}

// pollProfileStore checks the teamserver store for new or updated profile
// overrides at most once every 5 seconds.
func (s *httpServer) pollProfileStore() {
	now := time.Now()
	if now.Sub(s.profileStoreCheck) < 5*time.Second {
		return
	}
	s.profileStoreCheck = now
	s.reloadAllProfiles()
}

// forceReloadProfiles bypasses the 5-second throttle and reloads all profiles
// from the store immediately.
func (s *httpServer) forceReloadProfiles() {
	s.reloadAllProfiles()
	s.profileStoreCheck = time.Now()
}

func (s *httpServer) reloadAllProfiles() {
	if s.ts == nil {
		return
	}
	keys, err := s.ts.TsExtenderDataKeys(extenderNameProfiles)
	if err != nil {
		return
	}
	activeKeys := make(map[string]struct{}, len(keys))
	changed := false
	for _, agentID := range keys {
		activeKeys[agentID] = struct{}{}
		if s.loadProfileFromStore(agentID) {
			changed = true
		}
	}
	s.agentProfiles.Range(func(key, _ any) bool {
		if _, ok := activeKeys[key.(string)]; !ok {
			s.agentProfiles.Delete(key)
			s.agentPrevProfiles.Delete(key)
			s.profileStoreRaw.Delete(key)
			naxListenerLogInfo("removed stale profile override for agent %s", key.(string))
			changed = true
		}
		return true
	})
	if changed {
		s.rebuildBeaconIDHeaders()
	}
}
