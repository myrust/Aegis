package singbox

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// SeriesBucketsCount is the number of hourly buckets in a 24-hour cycle.
const SeriesBucketsCount = 24

// OutboundStats collects real-time outbound traffic statistics (reject, WARP, direct).
type OutboundStats struct {
	mu           sync.RWMutex
	NumReject    uint64   `json:"num_reject"`
	NumWARP      uint64   `json:"num_warp"`
	NumDirect    uint64   `json:"num_direct"`
	RejectSeries []uint64 `json:"reject_series"`
	WARPSeries   []uint64 `json:"warp_series"`
	DirectSeries []uint64 `json:"direct_series"`

	lastBucketHour int
	filePath       string
	seenConnIDs    map[string]bool
}

// NewOutboundStats initializes a new stats collector with 24-hour buckets.
func NewOutboundStats(filePath string) *OutboundStats {
	s := &OutboundStats{
		filePath:       filePath,
		lastBucketHour: time.Now().Hour(),
		seenConnIDs:    make(map[string]bool),
		RejectSeries:   make([]uint64, SeriesBucketsCount),
		WARPSeries:     make([]uint64, SeriesBucketsCount),
		DirectSeries:   make([]uint64, SeriesBucketsCount),
	}
	s.load()
	return s
}

// load loads existing metrics from disk if available.
func (s *OutboundStats) load() {
	if s.filePath == "" {
		return
	}
	data, err := os.ReadFile(s.filePath)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var tmp struct {
		NumReject    uint64   `json:"num_reject"`
		NumWARP      uint64   `json:"num_warp"`
		NumDirect    uint64   `json:"num_direct"`
		RejectSeries []uint64 `json:"reject_series"`
		WARPSeries   []uint64 `json:"warp_series"`
		DirectSeries []uint64 `json:"direct_series"`
	}
	if err := json.Unmarshal(data, &tmp); err == nil {
		s.NumReject = tmp.NumReject
		s.NumWARP = tmp.NumWARP
		s.NumDirect = tmp.NumDirect
		if len(tmp.RejectSeries) == SeriesBucketsCount {
			s.RejectSeries = tmp.RejectSeries
		}
		if len(tmp.WARPSeries) == SeriesBucketsCount {
			s.WARPSeries = tmp.WARPSeries
		}
		if len(tmp.DirectSeries) == SeriesBucketsCount {
			s.DirectSeries = tmp.DirectSeries
		}
	}
}

// save writes the current statistics to disk.
func (s *OutboundStats) save() {
	if s.filePath == "" {
		return
	}
	s.mu.RLock()
	data, err := json.Marshal(s)
	s.mu.RUnlock()
	if err == nil {
		_ = os.MkdirAll(filepath.Dir(s.filePath), 0o755)
		_ = os.WriteFile(s.filePath, data, 0o644)
	}
}

// checkHourlyShift advances the 24-hour sliding window if an hour has elapsed.
func (s *OutboundStats) checkHourlyShift() {
	currentHour := time.Now().Hour()
	if currentHour != s.lastBucketHour {
		s.lastBucketHour = currentHour
		if len(s.RejectSeries) >= SeriesBucketsCount {
			s.RejectSeries = append(s.RejectSeries[1:], 0)
		} else {
			s.RejectSeries = make([]uint64, SeriesBucketsCount)
		}
		if len(s.WARPSeries) >= SeriesBucketsCount {
			s.WARPSeries = append(s.WARPSeries[1:], 0)
		} else {
			s.WARPSeries = make([]uint64, SeriesBucketsCount)
		}
		if len(s.DirectSeries) >= SeriesBucketsCount {
			s.DirectSeries = append(s.DirectSeries[1:], 0)
		} else {
			s.DirectSeries = make([]uint64, SeriesBucketsCount)
		}
	}
}

// RecordReject increments the sing-box reject count.
func (s *OutboundStats) RecordReject() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.checkHourlyShift()
	s.NumReject++
	if len(s.RejectSeries) > 0 {
		s.RejectSeries[len(s.RejectSeries)-1]++
	}
	go s.save()
}

// RecordWARP increments the sing-box WARP outbound count.
func (s *OutboundStats) RecordWARP() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.checkHourlyShift()
	s.NumWARP++
	if len(s.WARPSeries) > 0 {
		s.WARPSeries[len(s.WARPSeries)-1]++
	}
	go s.save()
}

// RecordDirect increments the direct connection count.
func (s *OutboundStats) RecordDirect() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.checkHourlyShift()
	s.NumDirect++
	if len(s.DirectSeries) > 0 {
		s.DirectSeries[len(s.DirectSeries)-1]++
	}
	go s.save()
}

// ParseLogLine inspects sing-box stdout/stderr log text to extract route decisions.
func (s *OutboundStats) ParseLogLine(line string) {
	if line == "" {
		return
	}
	lower := strings.ToLower(line)

	// Detection patterns for reject/adblock
	if strings.Contains(lower, "reject") ||
		strings.Contains(lower, "adguard_block") ||
		strings.Contains(lower, "adguard-block") ||
		strings.Contains(lower, "outbound/reject") ||
		strings.Contains(lower, "action=reject") {
		s.RecordReject()
		return
	}

	// Detection patterns for WARP outbound routing
	if strings.Contains(lower, "outbound/warp") ||
		strings.Contains(lower, "-> warp") ||
		strings.Contains(lower, "route(warp)") ||
		strings.Contains(lower, "warp-out") {
		s.RecordWARP()
		return
	}

	// Detection patterns for Direct routing
	if strings.Contains(lower, "outbound/direct") ||
		strings.Contains(lower, "-> direct") ||
		strings.Contains(lower, "route(direct)") {
		s.RecordDirect()
		return
	}
}

// PollClashAPI inspects sing-box's Clash API /connections endpoint to reconcile active connections.
func (s *OutboundStats) PollClashAPI(client *http.Client, apiURL string, secret string) {
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	req, err := http.NewRequest(http.MethodGet, apiURL+"/connections", nil)
	if err != nil {
		return
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	var data struct {
		Connections []struct {
			ID     string   `json:"id"`
			Chains []string `json:"chains"`
		} `json:"connections"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Keep seen set under control
	if len(s.seenConnIDs) > 50000 {
		s.seenConnIDs = make(map[string]bool)
	}

	for _, conn := range data.Connections {
		if s.seenConnIDs[conn.ID] {
			continue
		}
		s.seenConnIDs[conn.ID] = true

		s.checkHourlyShift()
		isWARP := false
		isReject := false
		for _, chain := range conn.Chains {
			cLower := strings.ToLower(chain)
			if strings.Contains(cLower, "warp") {
				isWARP = true
				break
			} else if strings.Contains(cLower, "reject") {
				isReject = true
				break
			}
		}

		if isWARP {
			s.NumWARP++
			if len(s.WARPSeries) > 0 {
				s.WARPSeries[len(s.WARPSeries)-1]++
			}
		} else if isReject {
			s.NumReject++
			if len(s.RejectSeries) > 0 {
				s.RejectSeries[len(s.RejectSeries)-1]++
			}
		} else {
			s.NumDirect++
			if len(s.DirectSeries) > 0 {
				s.DirectSeries[len(s.DirectSeries)-1]++
			}
		}
	}
}

// GetStats returns safe copies of metrics for the HTTP API.
func (s *OutboundStats) GetStats() (numReject, numWARP, numDirect uint64, rejectSeries, warpSeries, directSeries []uint64) {
	s.mu.Lock()
	s.checkHourlyShift()
	numReject = s.NumReject
	numWARP = s.NumWARP
	numDirect = s.NumDirect

	rejectSeries = make([]uint64, len(s.RejectSeries))
	copy(rejectSeries, s.RejectSeries)

	warpSeries = make([]uint64, len(s.WARPSeries))
	copy(warpSeries, s.WARPSeries)

	directSeries = make([]uint64, len(s.DirectSeries))
	copy(directSeries, s.DirectSeries)
	s.mu.Unlock()

	return numReject, numWARP, numDirect, rejectSeries, warpSeries, directSeries
}

// StreamLogReader reads log lines from an io.Reader and parses each for statistics.
func (s *OutboundStats) StreamLogReader(r io.Reader, logFunc func(string)) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			s.ParseLogLine(line)
			if logFunc != nil {
				logFunc(line)
			}
		}
	}
}
