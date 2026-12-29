package daemon

import (
	"errors"
	"os"

	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/logger"
)

// checkRuleFile reports why path cannot be used as a rule file, or nil if it can.
// An empty path means the file was deliberately turned off (`routes_file=`).
func checkRuleFile(path string) error {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.IsDir() {
		return &os.PathError{Op: "read", Path: path, Err: errors.New("is a directory")}
	}
	return nil
}

// warnMissingRuleFiles logs every rule file that cannot be read at startup. The engine treats
// such a file as "no rules", so a mistyped path would otherwise disable all blocking silently.
// It logs at error level because many nodes run with log_level=error.
func warnMissingRuleFiles(cfg *config.Config) {
	for _, r := range []struct{ key, path string }{
		{"routes_file", cfg.RoutesPath},
		{"block_list_file", cfg.BlockListPath},
		{"white_list_file", cfg.WhiteListPath},
		{"dns_file", cfg.DNSConfigPath},
	} {
		if err := checkRuleFile(r.path); err != nil {
			logger.Errorf("WARNING: %s is not usable, its rules are NOT in effect: %v", r.key, err)
		}
	}
}
