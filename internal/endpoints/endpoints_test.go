package endpoints

import "testing"

func TestStaticTokenAccess(t *testing.T) {
	for _, tc := range []struct {
		tier        StaticTokenTier
		admin, read bool
	}{
		{StaticTierOff, false, false}, {StaticTierRead, false, true}, {StaticTierAdmin, true, true},
	} {
		if StaticTokenOpens(tc.tier, MCPEndpoints[AdminMCPPath]) != tc.admin || StaticTokenOpens(tc.tier, MCPEndpoints[ReadMCPPath]) != tc.read {
			t.Errorf("wrong route access for %q", tc.tier)
		}
	}
}
