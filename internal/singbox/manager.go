package singbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

// Status provides runtime information about the sing-box service.
type Status struct {
	Enabled      bool      `json:"enabled"`
	Running      bool      `json:"running"`
	PID          int       `json:"pid,omitempty"`
	StartTime    time.Time `json:"start_time,omitempty"`
	Version      string    `json:"version,omitempty"`
	BinaryPath   string    `json:"binary_path"`
	ConfigPath   string    `json:"config_path"`
	TUNEnabled   bool      `json:"tun_enabled"`
	TUNInterface string    `json:"tun_interface,omitempty"`
	ClashAPIPort uint16    `json:"clash_api_port"`
	WARPEnabled  bool      `json:"warp_enabled"`
	LastError    string    `json:"last_error,omitempty"`
}

// Manager controls the lifecycle of the sing-box child process.
type Manager struct {
	mu         sync.Mutex
	cfg        *Config
	logger     *slog.Logger
	cmd        *exec.Cmd
	running    bool
	startTime  time.Time
	lastError  string
	cancel     context.CancelFunc
	configPath string
	version    string
	stats      *OutboundStats
}

// NewManager creates a new sing-box process manager.
func NewManager(cfg *Config, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	m := &Manager{
		cfg:    cfg,
		logger: logger.With(slogutil.KeyPrefix, "singbox"),
		stats:  NewOutboundStats(filepath.Join(cfg.DataDir, "outbound_stats.json")),
	}
	m.configPath = filepath.Join(cfg.DataDir, "config.json")
	go func() {
		_, _ = m.DetectVersion()
	}()
	return m
}

// OutboundStats returns the stats collector instance.
func (m *Manager) OutboundStats() *OutboundStats {
	return m.stats
}

// GetOutboundStats returns copies of current reject, WARP and direct counts and 24h series.
func (m *Manager) GetOutboundStats() (numReject, numWARP, numDirect uint64, rejectSeries, warpSeries, directSeries []uint64) {
	if m.stats == nil {
		return 0, 0, 0, make([]uint64, SeriesBucketsCount), make([]uint64, SeriesBucketsCount), make([]uint64, SeriesBucketsCount)
	}

	return m.stats.GetStats()
}

// Config returns the current configuration.
func (m *Manager) Config() *Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// UpdateConfig updates the configuration and re-renders the JSON config file.
func (m *Manager) UpdateConfig(cfg *Config) error {
	m.mu.Lock()
	m.cfg = cfg
	m.configPath = filepath.Join(cfg.DataDir, "config.json")
	m.mu.Unlock()

	if err := WriteConfigFile(cfg, m.configPath); err != nil {
		return fmt.Errorf("writing config file: %w", err)
	}

	if m.IsRunning() {
		return m.Reload()
	}
	return nil
}

// CheckConfig validates a config file using the sing-box binary check command.
func (m *Manager) CheckConfig(configPath string) error {
	m.mu.Lock()
	binPath := m.cfg.BinaryPath
	m.mu.Unlock()

	if _, err := os.Stat(binPath); err != nil {
		return fmt.Errorf("binary not found at %s: %w", binPath, err)
	}

	cmd := exec.Command(binPath, "check", "-c", configPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("check failed (%v): %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

// DetectVersion executes 'sing-box version' to obtain version details.
func (m *Manager) DetectVersion() (string, error) {
	m.mu.Lock()
	binPath := m.cfg.BinaryPath
	m.mu.Unlock()

	if _, err := os.Stat(binPath); err != nil {
		return "", fmt.Errorf("binary not found: %w", err)
	}

	cmd := exec.Command(binPath, "version")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("getting version: %w", err)
	}

	lines := strings.Split(string(output), "\n")
	if len(lines) > 0 && strings.TrimSpace(lines[0]) != "" {
		v := strings.TrimSpace(lines[0])
		v = strings.TrimPrefix(v, "sing-box version ")
		m.mu.Lock()
		m.version = v
		m.mu.Unlock()
		return v, nil
	}
	return "unknown", nil
}

// Start launches the sing-box process if not already running.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.running {
		return nil
	}

	m.cfg.Enabled = true

	binPath := m.cfg.BinaryPath
	if _, err := os.Stat(binPath); err != nil {
		m.lastError = fmt.Sprintf("sing-box binary not found at %s", binPath)
		return fmt.Errorf("%s: %w", m.lastError, err)
	}

	if err := os.MkdirAll(m.cfg.DataDir, 0o755); err != nil {
		m.lastError = fmt.Sprintf("cannot create data dir: %v", err)
		return err
	}

	// Render config file
	if err := WriteConfigFile(m.cfg, m.configPath); err != nil {
		m.lastError = fmt.Sprintf("failed to render config: %v", err)
		return err
	}

	// Validate config syntax before launch
	checkCmd := exec.Command(binPath, "check", "-c", m.configPath)
	if out, err := checkCmd.CombinedOutput(); err != nil {
		m.lastError = fmt.Sprintf("config check failed: %s", strings.TrimSpace(string(out)))
		return fmt.Errorf("%s", m.lastError)
	}

	procCtx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel

	cmd := exec.CommandContext(procCtx, binPath, "run", "-c", m.configPath)

	// Capture output
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return err
	}
	cmd.Stderr = cmd.Stdout // merge stderr into stdout

	if err := cmd.Start(); err != nil {
		cancel()
		m.lastError = fmt.Sprintf("failed to start process: %v", err)
		return err
	}

	m.cmd = cmd
	m.running = true
	m.startTime = time.Now()
	m.lastError = ""

	pid := cmd.Process.Pid
	m.logger.InfoContext(ctx, "sing-box started successfully", "pid", pid, "config", m.configPath)

	// Stream log lines in background and record routing statistics
	go m.streamLogs(stdoutPipe)

	// Periodically inspect Clash API connections as a secondary metrics source
	go func(procCtx context.Context) {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-procCtx.Done():
				return
			case <-ticker.C:
				m.mu.Lock()
				port := m.cfg.ClashAPIPort
				secret := m.cfg.ClashAPISecret
				m.mu.Unlock()
				if port > 0 {
					apiURL := fmt.Sprintf("http://127.0.0.1:%d", port)
					m.stats.PollClashAPI(nil, apiURL, secret)
				}
			}
		}
	}(procCtx)

	// Monitor child process exit
	go m.waitProcess(cmd)

	return nil
}

func (m *Manager) streamLogs(r io.Reader) {
	if m.stats != nil {
		m.stats.StreamLogReader(r, func(line string) {
			m.logger.Debug("singbox: " + line)
		})
	} else {
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				line := strings.TrimSpace(string(buf[:n]))
				if line != "" {
					m.logger.Debug("singbox: " + line)
				}
			}
			if err != nil {
				return
			}
		}
	}
}

func (m *Manager) waitProcess(cmd *exec.Cmd) {
	err := cmd.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()

	// Only update state if this was our current command
	if m.cmd == cmd {
		m.running = false
		m.cmd = nil
		if err != nil {
			m.lastError = fmt.Sprintf("process exited: %v", err)
			m.logger.Warn("sing-box process exited unexpectedly", slogutil.KeyError, err)
		} else {
			m.logger.Info("sing-box process exited cleanly")
		}
	}
}

// Stop gracefully stops the sing-box process.
func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.running || m.cmd == nil || m.cmd.Process == nil {
		return nil
	}

	m.logger.Info("stopping sing-box process", "pid", m.cmd.Process.Pid)

	// Request interrupt
	if err := m.cmd.Process.Signal(os.Interrupt); err != nil {
		_ = m.cmd.Process.Kill()
	}

	if m.cancel != nil {
		m.cancel()
	}

	done := make(chan struct{})
	go func(proc *os.Process) {
		_, _ = proc.Wait()
		close(done)
	}(m.cmd.Process)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = m.cmd.Process.Kill()
	}

	m.running = false
	m.cmd = nil
	return nil
}

// Reload sends SIGHUP to the running sing-box process to reload configuration.
func (m *Manager) Reload() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.running || m.cmd == nil || m.cmd.Process == nil {
		return nil
	}

	m.logger.Info("reloading sing-box config in-flight", "pid", m.cmd.Process.Pid)

	if runtime.GOOS != "windows" {
		if err := m.cmd.Process.Signal(syscall.SIGHUP); err == nil {
			return nil
		}
	}

	// Fallback to restart if SIGHUP fails or on Windows
	go func() {
		ctx := context.Background()
		_ = m.Stop()
		_ = m.Start(ctx)
	}()
	return nil
}

// Restart stops and restarts the sing-box process.
func (m *Manager) Restart(ctx context.Context) error {
	if err := m.Stop(); err != nil {
		return err
	}
	return m.Start(ctx)
}

// IsRunning reports whether the process is currently running.
func (m *Manager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

// Status returns a snapshot of current status.
func (m *Manager) Status() *Status {
	m.mu.Lock()
	defer m.mu.Unlock()

	st := &Status{
		Enabled:      m.cfg.Enabled,
		Running:      m.running,
		BinaryPath:   m.cfg.BinaryPath,
		ConfigPath:   m.configPath,
		TUNEnabled:   m.cfg.TUNEnabled,
		TUNInterface: m.cfg.TUNInterface,
		ClashAPIPort: m.cfg.ClashAPIPort,
		WARPEnabled:  m.cfg.WARP.Enabled,
		LastError:    m.lastError,
	}

	if m.running && m.cmd != nil && m.cmd.Process != nil {
		st.PID = m.cmd.Process.Pid
		st.StartTime = m.startTime
	}

	if m.version == "" || m.version == "unknown" {
		binPath := m.cfg.BinaryPath
		if _, err := os.Stat(binPath); err == nil {
			cmd := exec.Command(binPath, "version")
			if output, err := cmd.Output(); err == nil {
				lines := strings.Split(string(output), "\n")
				if len(lines) > 0 && strings.TrimSpace(lines[0]) != "" {
					v := strings.TrimSpace(lines[0])
					m.version = strings.TrimPrefix(v, "sing-box version ")
				}
			}
		}
	}

	if m.version != "" {
		st.Version = m.version
	}

	return st
}

// WARPCheckResult reports the connectivity and latency test of the WARP outbound.
type WARPCheckResult struct {
	OK       bool   `json:"ok"`
	DelayMS  int    `json:"delay_ms,omitempty"`
	Endpoint string `json:"endpoint"`
	Message  string `json:"message"`
}

// CheckWARP performs an active delay and handshake probe against the WARP outbound.
func (m *Manager) CheckWARP(ctx context.Context) (*WARPCheckResult, error) {
	m.mu.Lock()
	running := m.running
	endpoint := m.cfg.WARP.Endpoint
	clashPort := m.cfg.ClashAPIPort
	secret := m.cfg.ClashAPISecret
	m.mu.Unlock()

	res := &WARPCheckResult{
		Endpoint: endpoint,
	}

	if !running {
		res.OK = false
		res.Message = "sing-box 引擎未运行"
		return res, nil
	}

	if clashPort == 0 {
		clashPort = DefaultClashAPIPort
	}

	apiURL := fmt.Sprintf("http://127.0.0.1:%d/proxies/warp/delay?url=http://www.gstatic.com/generate_204&timeout=5000", clashPort)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		res.OK = false
		res.Message = fmt.Sprintf("创建请求失败: %v", err)
		return res, nil
	}

	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}

	client := &http.Client{Timeout: 7 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		res.OK = false
		res.Message = fmt.Sprintf("探测请求失败: %v", err)
		return res, nil
	}
	defer resp.Body.Close()

	var data struct {
		Delay   int    `json:"delay"`
		Message string `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		res.OK = false
		res.Message = fmt.Sprintf("解析探测响应失败: %v", err)
		return res, nil
	}

	if data.Delay > 0 {
		res.OK = true
		res.DelayMS = data.Delay
		res.Message = fmt.Sprintf("WARP 出口连接正常，握手延迟 %d ms", data.Delay)
	} else if data.Message != "" {
		res.OK = false
		res.Message = fmt.Sprintf("WARP 探测未连通: %s (请检查密钥对与网络配置)", data.Message)
	} else {
		res.OK = false
		res.Message = "WARP 未响应有效握手数据"
	}

	return res, nil
}
