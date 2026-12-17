package config

import "testing"

func TestUseRBACDefaults(t *testing.T) {
	if v, ok := UseRBACField.DefaultValue.(bool); !ok || v {
		t.Errorf("use-rbac runtime default = %v, want false", UseRBACField.DefaultValue)
	}
	if v, ok := UseRBACField.SuggestedValue.(bool); !ok || !v {
		t.Errorf("use-rbac suggested value = %v, want true", UseRBACField.SuggestedValue)
	}

	var cfg Sentinelone
	if cfg.GetBool("use-rbac") {
		t.Error("a config without use-rbac must read as false")
	}
}
