package auth

import "testing"

func TestUseCloudBeesOIDCProvider(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want bool
	}{
		{"OIDC role, no keys", Config{RoleToAssume: "arn:aws:iam::1:role/r"}, true},
		{"web identity token file, no keys", Config{RoleToAssume: "r", WebIdentityTokenFile: "/tmp/t"}, true},
		{"static keys plus role", Config{RoleToAssume: "r", AccessKeyID: "AKIA"}, false},
		{"role chaining", Config{RoleToAssume: "r", RoleChaining: true}, false},
		{"no role", Config{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.useCloudBeesOIDCProvider(); got != tt.want {
				t.Fatalf("useCloudBeesOIDCProvider() = %v, want %v", got, tt.want)
			}
		})
	}
}
