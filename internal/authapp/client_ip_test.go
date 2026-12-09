package authapp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestClientIPThroughTrustedProxies(t *testing.T) {
	t.Parallel()

	proxies, err := parseTrustedProxies([]string{"10.80.0.0/24", "2001:db8:1::/64"})
	if err != nil {
		t.Fatal(err)
	}

	security := &runtimeSecurity{trustedProxies: proxies}

	for _, tc := range []struct {
		name, peer string
		headers    []string
		want       string
	}{
		{"direct", "192.0.2.4:1234", []string{"192.0.2.7"}, "192.0.2.4"},
		{"one proxy", "10.80.0.50:1234", []string{"192.0.2.4"}, "192.0.2.4"},
		{"chain", "10.80.0.50:1234", []string{"192.0.2.4", "2001:db8:1::12"}, "192.0.2.4"},
		{"stop at edge", "10.80.0.50:1234", []string{"192.0.2.7, 192.0.2.4"}, "192.0.2.4"},
		{"invalid hop", "10.80.0.50:1234", []string{"192.0.2.4, invalid"}, "10.80.0.50"},
		{"missing chain", "10.80.0.50:1234", nil, "10.80.0.50"},
		{"IPv4 mapped", "[::ffff:10.80.0.50]:1234", []string{"::ffff:192.0.2.4"}, "192.0.2.4"},
		{"IPv6 client", "[2001:db8:1::80]:1234", []string{"2001:db8:2::4"}, "2001:db8:2::4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
			req.RemoteAddr = tc.peer

			for _, header := range tc.headers {
				req.Header.Add("X-Forwarded-For", header)
			}

			if got := security.clientIP(req); got != tc.want {
				t.Fatalf("client IP = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTokenRateLimitSeparatesClientsBehindProxy(t *testing.T) {
	cfg := testRuntimeConfig(t)
	cfg.TrustedProxyCIDRs = []string{"10.80.0.50/32"}
	cfg.RateLimits.Token = EndpointRateLimitConfig{Limit: 1, Window: "1m"}
	runtime, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	router := gin.New()

	if err := runtime.Mount(router); err != nil {
		t.Fatal(err)
	}

	post := func(ip string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type": {"client_credentials"},
			"audience":   {"billing-api"},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-For", ip)
		req.RemoteAddr = "10.80.0.50:1234"
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)

		return response
	}

	if response := post("192.0.2.4"); response.Code != http.StatusUnauthorized {
		t.Fatalf("first client = %d, want 401", response.Code)
	}

	if response := post("192.0.2.4"); response.Code != http.StatusTooManyRequests ||
		response.Header().Get("Retry-After") == "" {
		t.Fatalf("first client at limit = %d, want 429 and Retry-After", response.Code)
	}

	if response := post("192.0.2.5"); response.Code != http.StatusUnauthorized {
		t.Fatalf("second client = %d, want independent quota", response.Code)
	}
}
