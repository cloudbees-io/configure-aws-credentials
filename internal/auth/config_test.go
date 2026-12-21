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

func TestDefaultRoleDurationSeconds(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want int32
	}{
		{"OIDC role, no keys", Config{RoleToAssume: "r"}, 3600},
		{"static keys plus role", Config{RoleToAssume: "r", AccessKeyID: "AKIA", SecretAccessKey: "s"}, 3600},
		{"role chaining", Config{RoleToAssume: "r", RoleChaining: true}, 3600},
		{"session token", Config{AccessKeyID: "AKIA", SecretAccessKey: "s", SessionToken: "t"}, 3600},
		{"static keys, no role", Config{AccessKeyID: "AKIA", SecretAccessKey: "s"}, 6 * 3600},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.defaultRoleDurationSeconds(); got != tt.want {
				t.Fatalf("defaultRoleDurationSeconds() = %d, want %d", got, tt.want)
			}
		})
	}
}
