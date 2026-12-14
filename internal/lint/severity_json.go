package lint

import (
	"encoding/json"
	"fmt"
)

// UnmarshalJSON reads a severity name such as "high", so reports written
// with --json can be read back by other tools.
func (s *Severity) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err != nil {
		return err
	}
	sev, ok := ParseSeverity(name)
	if !ok {
		return fmt.Errorf("unknown severity %q", name)
	}
	*s = sev
	return nil
}
