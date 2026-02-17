package providers

import (
	"net/url"
	"regexp"
	"testing"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/stretchr/testify/assert"
)

func TestMakeLoginURL_ScopeMerging(t *testing.T) {
	testCases := []struct {
		name           string
		configuredScope string
		extraParams     url.Values
		expectedScope   string
	}{
		{
			name:            "No extra scope",
			configuredScope: "openid profile",
			extraParams:     url.Values{},
			expectedScope:   "openid profile",
		},
		{
			name:            "Single extra scope",
			configuredScope: "openid profile",
			extraParams:     url.Values{"scope": {"email"}},
			expectedScope:   "openid profile email",
		},
		{
			name:            "Multiple extra scopes",
			configuredScope: "openid",
			extraParams:     url.Values{"scope": {"profile email"}},
			expectedScope:   "openid profile email",
		},
		{
			name:            "Duplicate scopes",
			configuredScope: "openid profile",
			extraParams:     url.Values{"scope": {"openid", "email profile"}},
			expectedScope:   "openid profile email",
		},
		{
			name:            "Empty configured scope",
			configuredScope: "",
			extraParams:     url.Values{"scope": {"openid"}},
			expectedScope:   "openid",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p := &ProviderData{
				LoginURL: &url.URL{Scheme: "https", Host: "example.com", Path: "/auth"},
				Scope:    tc.configuredScope,
				ClientID: "client",
			}
			result := makeLoginURL(p, "http://app/callback", "state", tc.extraParams)
			params := result.Query()
			assert.Equal(t, tc.expectedScope, params.Get("scope"))
		})
	}
}

func TestMakeLoginURL_ResourceMerging(t *testing.T) {
	testCases := []struct {
		name              string
		configuredResource string
		extraParams        url.Values
		expectedResources  []string
	}{
		{
			name:               "No extra resource",
			configuredResource: "res1",
			extraParams:        url.Values{},
			expectedResources:  []string{"res1"},
		},
		{
			name:               "Extra resource",
			configuredResource: "res1",
			extraParams:        url.Values{"resource": {"res2"}},
			expectedResources:  []string{"res1", "res2"},
		},
		{
			name:               "Duplicate resource",
			configuredResource: "res1",
			extraParams:        url.Values{"resource": {"res1", "res2"}},
			expectedResources:  []string{"res1", "res2"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p := &ProviderData{
				LoginURL: &url.URL{Scheme: "https", Host: "example.com", Path: "/auth"},
				ClientID: "client",
			}
			if tc.configuredResource != "" {
				u, _ := url.Parse(tc.configuredResource)
				p.ProtectedResource = u
			}
			result := makeLoginURL(p, "http://app/callback", "state", tc.extraParams)
			params := result.Query()
			assert.ElementsMatch(t, tc.expectedResources, params["resource"])
		})
	}
}

func TestProviderData_DefaultAllowList(t *testing.T) {
	data := &ProviderData{}
	// Initially empty config
	data.compileLoginParams(nil)

	// Verify scope and resource are allowed by default
	overrides := url.Values{
		"scope":    {"api://foo/read"},
		"resource": {"urn:res1"},
		"ignored":  {"value"},
	}

	params := data.LoginURLParams(overrides)
	assert.Equal(t, "api://foo/read", params.Get("scope"))
	assert.Equal(t, "urn:res1", params.Get("resource"))
	assert.False(t, params.Has("ignored"))
}

func TestProviderData_ExplicitConfigOverridesDefaultAllow(t *testing.T) {
	data := &ProviderData{}
	// Explicitly allow ONLY scope with a specific pattern
	data.compileLoginParams([]options.LoginURLParameter{
		{
			Name: "scope",
			Allow: []options.URLParameterRule{
				{Pattern: ptr.To("^api://.*$")},
			},
		},
	})

	overrides := url.Values{
		"scope":    {"openid", "api://foo"},
		"resource": {"urn:res1"},
	}

	params := data.LoginURLParams(overrides)
	// ONLY api://foo should be allowed for scope
	assert.Equal(t, []string{"api://foo"}, params["scope"])
	// resource was NOT allowed explicitly, but since we provided loginURLParameters, 
	// our default logic should still apply? 
	// Wait, my implementation adds defaults if !p.seenParameter(name).
	// Since "resource" was NOT in paramConfig, it SHOULD still be allowed by default.
	assert.Equal(t, "urn:res1", params.Get("resource"))
}

// Helper function to match what's used in providers.go
func ptr[T any](v T) *T {
	return &v
}
