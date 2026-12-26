package singbox

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

// RuleSync handles extraction, conversion, deduplication, and compilation of
// AdGuard Home rules into sing-box compatible binary rule sets (.srs).
type RuleSync struct {
	mu         sync.Mutex
	mgr        *Manager
	logger     *slog.Logger
	outputPath string
	lastSync   time.Time
	ruleCount  int
}

// NewRuleSync creates a new rule synchronizer.
func NewRuleSync(mgr *Manager, logger *slog.Logger) *RuleSync {
	if logger == nil {
		logger = slog.Default()
	}
	cfg := mgr.Config()
	outPath := cfg.Routing.RejectRuleSetPath
	if outPath == "" {
		outPath = filepath.Join(cfg.DataDir, "adguard_block.srs")
	}

	return &RuleSync{
		mgr:        mgr,
		logger:     logger.With(slogutil.KeyPrefix, "singbox_rulesync"),
		outputPath: outPath,
	}
}

// Stats returns information about the last rule synchronization.
type RuleSyncStats struct {
	LastSync   time.Time `json:"last_sync"`
	RuleCount  int       `json:"rule_count"`
	OutputPath string    `json:"output_path"`
}

// Stats returns the latest sync statistics.
func (rs *RuleSync) Stats() RuleSyncStats {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	return RuleSyncStats{
		LastSync:   rs.lastSync,
		RuleCount:  rs.ruleCount,
		OutputPath: rs.outputPath,
	}
}

// Sync compiles given in-memory rules (e.g. UserRules) and disk filter list files
// into the target .srs rule-set and notifies sing-box to reload.
func (rs *RuleSync) Sync(userRules []string, filterFilePaths []string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	binPath := rs.mgr.Config().BinaryPath
	if _, err := os.Stat(binPath); err != nil {
		return fmt.Errorf("sing-box binary not found at %s: %w", binPath, err)
	}

	tmpDir, err := os.MkdirTemp("", "agh_singbox_rules_*")
	if err != nil {
		return fmt.Errorf("creating temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	combinedFile := filepath.Join(tmpDir, "combined_rules.txt")
	f, err := os.OpenFile(combinedFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("creating combined rule file: %w", err)
	}

	writer := bufio.NewWriter(f)
	seen := make(map[string]struct{})
	totalRules := 0

	writeRule := func(line string) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "!") || strings.HasPrefix(trimmed, "#") {
			return
		}
		if _, exists := seen[trimmed]; exists {
			return
		}
		seen[trimmed] = struct{}{}
		_, _ = writer.WriteString(trimmed + "\n")
		totalRules++
	}

	// 1. Write user-defined custom rules
	for _, rule := range userRules {
		writeRule(rule)
	}

	// 2. Read and append filter files (from AGH data/filters)
	for _, p := range filterFilePaths {
		file, oErr := os.Open(p)
		if oErr != nil {
			rs.logger.Debug("skipping unreadable filter file", "path", p, slogutil.KeyError, oErr)
			continue
		}

		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			writeRule(scanner.Text())
		}
		_ = file.Close()
	}

	if totalRules == 0 {
		// Sing-box requires at least one valid rule; write a dummy placeholder rule that never matches.
		_, _ = writer.WriteString("||adguard-empty-placeholder.invalid^\n")
	}

	if err = writer.Flush(); err != nil {
		_ = f.Close()
		return fmt.Errorf("flushing rule buffer: %w", err)
	}
	_ = f.Close()

	// Ensure destination directory exists
	if err = os.MkdirAll(filepath.Dir(rs.outputPath), 0o755); err != nil {
		return fmt.Errorf("creating dir for ruleset: %w", err)
	}

	tmpSRS := filepath.Join(tmpDir, "output.srs")
	cmd := exec.Command(binPath, "rule-set", "convert", combinedFile, "-t", "adguard", "-o", tmpSRS)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("converting ruleset via sing-box (%v): %s", err, strings.TrimSpace(string(output)))
	}

	// Atomic rename to final output path
	if err = os.Rename(tmpSRS, rs.outputPath); err != nil {
		// Fallback to copy if cross-device link
		if copyErr := copyFile(tmpSRS, rs.outputPath); copyErr != nil {
			return fmt.Errorf("moving compiled ruleset: %w", copyErr)
		}
	}

	rs.ruleCount = totalRules
	rs.lastSync = time.Now()
	rs.logger.Info("synchronized rules to sing-box rule-set", "rules", totalRules, "path", rs.outputPath)

	// If sing-box is running, reload configuration to pick up new rule set
	if rs.mgr.IsRunning() {
		if rErr := rs.mgr.Reload(); rErr != nil {
			rs.logger.Warn("failed to reload sing-box after rule sync", slogutil.KeyError, rErr)
		}
	}

	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}
