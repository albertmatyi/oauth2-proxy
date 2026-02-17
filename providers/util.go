package providers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/oauth2"
)

const (
	tokenTypeBearer = "Bearer"
	tokenTypeToken  = "token"

	acceptHeader          = "Accept"
	acceptApplicationJSON = "application/json"
)

func makeAuthorizationHeader(prefix, token string, extraHeaders map[string]string) http.Header {
	header := make(http.Header)
	for key, value := range extraHeaders {
		header.Add(key, value)
	}
	header.Set("Authorization", fmt.Sprintf("%s %s", prefix, token))
	return header
}

func makeOIDCHeader(accessToken string) http.Header {
	// extra headers required by the IDP when making authenticated requests
	extraHeaders := map[string]string{
		acceptHeader: acceptApplicationJSON,
	}
	return makeAuthorizationHeader(tokenTypeBearer, accessToken, extraHeaders)
}

func makeLoginURL(p *ProviderData, redirectURI, state string, extraParams url.Values) url.URL {
	a := *p.LoginURL
	params, _ := url.ParseQuery(a.RawQuery)
	params.Set("redirect_uri", redirectURI)
	params.Set("client_id", p.ClientID)
	params.Set("response_type", "code")
	params.Add("state", state)

	scopes := splitSpaceSeparated(p.Scope)
	var resources []string
	if p.ProtectedResource != nil && p.ProtectedResource.String() != "" {
		resources = append(resources, p.ProtectedResource.String())
	}

	for n, p := range extraParams {
		for _, v := range p {
			switch n {
			case "scope":
				scopes = append(scopes, splitSpaceSeparated(v)...)
			case "resource":
				resources = append(resources, v)
			default:
				params.Add(n, v)
			}
		}
	}

	if len(scopes) > 0 {
		params.Set("scope", joinSpaceSeparated(uniqueStrings(scopes)))
	}
	for _, r := range uniqueStrings(resources) {
		params.Add("resource", r)
	}

	a.RawQuery = params.Encode()
	return a
}

func splitSpaceSeparated(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Fields(s)
}

func joinSpaceSeparated(s []string) string {
	return strings.Join(s, " ")
}

func uniqueStrings(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	u := make([]string, 0, len(s))
	m := make(map[string]struct{})
	for _, v := range s {
		if _, ok := m[v]; !ok {
			m[v] = struct{}{}
			u = append(u, v)
		}
	}
	return u
}

// getIDToken extracts an IDToken stored in the `Extra` fields of an
// oauth2.Token
func getIDToken(token *oauth2.Token) string {
	idToken, ok := token.Extra("id_token").(string)
	if !ok {
		return ""
	}
	return idToken
}

// formatGroup coerces an OIDC groups claim into a string
// If it is non-string, marshal it into JSON.
func formatGroup(rawGroup interface{}) (string, error) {
	if group, ok := rawGroup.(string); ok {
		return group, nil
	}

	jsonGroup, err := json.Marshal(rawGroup)
	if err != nil {
		return "", err
	}
	return string(jsonGroup), nil
}
