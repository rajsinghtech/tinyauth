package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/tinyauthapp/tinyauth/internal/model"
)

func TestOAuthService_mapClaims(t *testing.T) {
	type testCase struct {
		description string
		config      model.OAuthServiceConfig
		claims      map[string]any
		expected    model.Claims
	}

	tests := []testCase{
		{
			description: "Maps the standard claims including picture",
			claims: map[string]any{
				"sub":                "123",
				"name":               "Test User",
				"email":              "test@example.com",
				"email_verified":     true,
				"preferred_username": "tester",
				"picture":            "https://example.com/test.png",
			},
			expected: model.Claims{
				Sub:               "123",
				Name:              "Test User",
				Email:             "test@example.com",
				EmailVerified:     true,
				PreferredUsername: "tester",
				Picture:           "https://example.com/test.png",
			},
		},
		{
			description: "Picture claim can be overridden",
			config: model.OAuthServiceConfig{
				Claims: model.OAuthServiceClaimsMap{Picture: "avatar"},
			},
			claims: map[string]any{
				"picture": "https://example.com/ignored.png",
				"avatar":  "https://example.com/avatar.png",
			},
			expected: model.Claims{Picture: "https://example.com/avatar.png"},
		},
		{
			description: "Missing picture is empty",
			claims:      map[string]any{"email": "test@example.com"},
			expected:    model.Claims{Email: "test@example.com"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			svc := NewOAuthService(tc.config, "test", context.TODO())
			assert.Equal(t, tc.expected, svc.mapClaims(tc.claims))
		})
	}
}
