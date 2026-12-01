//go:build linux

package nodeagent

import "testing"

func TestNativePipelineTableAcceptsOnlyTheStaticTablesOneToFive(t *testing.T) {
	for line, want := range map[string]bool{
		" cookie=0x0, table=1, priority=0 actions=resubmit(,6)":     true,
		" cookie=0x0, table=5, priority=100,reg2=0 actions=drop":    true,
		" cookie=0x0, table=2, priority=100,reg0=0x1 actions=learn": true,
		" cookie=0x0, table=10, priority=0 actions=output:3":        false,
		" cookie=0x0, table=6, priority=0 actions=output:3":         false,
		" cookie=0x0, table=0, priority=0 actions=output:3":         false,
	} {
		if got := nativePipelineTable.MatchString(line); got != want {
			t.Errorf("%q: %v, want %v", line, got, want)
		}
	}
}
