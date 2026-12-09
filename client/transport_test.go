package client

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTransportChecksRedirectOriginBeforeSending(t *testing.T) {
	t.Parallel()

	provider := New().TokenURL("https://issuer.example.test/token").Must()
	destination := "https://api.example.test/invoices"

	for _, origin := range []string{
		"https://other.example.test/invoices",
		"https://api.example.test:8443/invoices",
		"http://api.example.test/invoices",
	} {
		t.Run(origin, func(t *testing.T) {
			t.Parallel()

			from := httptest.NewRequest(http.MethodGet, origin, nil)
			req := httptest.NewRequest(http.MethodGet, destination, nil)
			req.Response = &http.Response{Request: from}
			transport := provider.Transport(roundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("redirect reached the base transport")

				return nil, nil
			}))

			if _, err := transport.RoundTrip(req); !errors.Is(err, errRedirectOrigin) {
				t.Fatalf("RoundTrip error = %v, want origin rejection", err)
			}
		})
	}
}

func TestAuthenticatedClientFollowsSameOriginRedirect(t *testing.T) {
	t.Parallel()

	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTokenResponse(w, "test-token", 900)
	}))
	defer auth.Close()

	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusTemporaryRedirect)

			return
		}

		w.WriteHeader(http.StatusNoContent)
	}))
	defer app.Close()

	provider := New().TokenURL(auth.URL).As("client", "secret").For("api").Must()
	res, err := provider.HTTPClient(nil).Get(app.URL + "/start")
	if err != nil {
		t.Fatal(err)
	}

	defer res.Body.Close()

	if res.StatusCode != http.StatusNoContent || res.Request.URL.Path != "/next" {
		t.Fatalf("unexpected response: %d %s", res.StatusCode, res.Request.URL.Path)
	}

	if res.Request.Header.Get("Authorization") != "" {
		t.Fatal("SDK attached its token to the returned response request")
	}
}

func TestTokenRedirectPolicyPreservesClientPolicyWithinOrigin(t *testing.T) {
	t.Parallel()

	original := httptest.NewRequest(http.MethodPost, "https://issuer.example.test/token", nil)
	same := httptest.NewRequest(http.MethodPost, "https://ISSUER.example.test:443/v2/token", nil)
	different := httptest.NewRequest(http.MethodPost, "https://another.example.test/v2/token", nil)
	policy := sameOriginRedirect(func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse })

	if err := policy(same, []*http.Request{original}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("same origin redirect error = %v, want client policy", err)
	}

	if err := policy(different, []*http.Request{original}); !errors.Is(err, errRedirectOrigin) {
		t.Fatalf("cross-origin redirect error = %v, want origin rejection", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestTargetAndTransportAuthorizeClonedRequest(t *testing.T) {
	t.Parallel()

	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTokenResponse(w, "transport-token", 900)
	}))
	defer auth.Close()

	provider := New().TokenURL(auth.URL).As("client", "secret").Must()
	target := provider.For("billing-api", "scope.write", "scope.read").Scopes("scope.read")
	authorized := make(chan *http.Request, 1)
	baseTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		authorized <- req

		return &http.Response{
			StatusCode: http.StatusNoContent,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})
	base := &http.Client{Transport: baseTransport, Timeout: 2 * time.Second}
	httpClient := target.HTTPClient(base)

	if httpClient == base {
		t.Fatal("NewHTTPClient returned the base client")
	}

	if httpClient.Timeout != base.Timeout ||
		reflect.ValueOf(base.Transport).Pointer() != reflect.ValueOf(baseTransport).Pointer() {
		t.Fatal("base client settings were not preserved")
	}

	req, err := http.NewRequest(http.MethodGet, "https://billing.example.test/invoices", nil)
	if err != nil {
		t.Fatal(err)
	}

	res, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	_ = res.Body.Close()

	got := <-authorized

	if got == req {
		t.Fatal("transport passed the original request to the base transport")
	}

	if got.Header.Get("Authorization") != "Bearer transport-token" {
		t.Fatalf("Authorization = %q", got.Header.Get("Authorization"))
	}

	if req.Header.Get("Authorization") != "" {
		t.Fatalf("original Authorization = %q", req.Header.Get("Authorization"))
	}

	token, err := target.Token(t.Context())

	if err != nil || token != "transport-token" {
		t.Fatalf("Token = %q, %v", token, err)
	}

	response, err := target.TokenResponse(t.Context())

	if err != nil || response.AccessToken != "transport-token" {
		t.Fatalf("TokenResponse = %#v, %v", response, err)
	}

	authorizeReq, err := http.NewRequest(http.MethodGet, "https://billing.example.test/invoices", nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := target.AuthorizeRequest(t.Context(), authorizeReq); err != nil {
		t.Fatal(err)
	}

	if authorizeReq.Header.Get("Authorization") != "Bearer transport-token" {
		t.Fatalf("Authorization = %q", authorizeReq.Header.Get("Authorization"))
	}
}

func TestTransportAndHTTPClientCopyScopes(t *testing.T) {
	t.Parallel()

	provider := New().TokenURL("https://auth.example.test/oauth/token").Must()
	scopes := []string{"scope.write", "scope.read"}
	httpClient := NewHTTPClient(&http.Client{}, provider, "api", scopes)
	scopes[0] = "mutated"

	transport, ok := httpClient.Transport.(*Transport)

	if !ok {
		t.Fatalf("transport = %T", httpClient.Transport)
	}

	if !reflect.DeepEqual(transport.Scopes, []string{"scope.read", "scope.write"}) {
		t.Fatalf("scopes = %#v", transport.Scopes)
	}

	targetTransport, ok := provider.For("api", "scope.write", "scope.read").Transport(nil).(*Transport)

	if !ok {
		t.Fatalf("target transport = %T", targetTransport)
	}

	if !reflect.DeepEqual(targetTransport.Scopes, []string{"scope.read", "scope.write"}) {
		t.Fatalf("target scopes = %#v", targetTransport.Scopes)
	}

	if _, ok := provider.Transport(nil).(*Transport); !ok {
		t.Fatal("Provider.Transport did not return *Transport")
	}

	if _, ok := provider.HTTPClient(nil).Transport.(*Transport); !ok {
		t.Fatal("Provider.HTTPClient did not install *Transport")
	}
}

func TestTransportRejectsMissingInputs(t *testing.T) {
	t.Parallel()

	req, err := http.NewRequest(http.MethodGet, "https://api.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}

	var transport *Transport

	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("nil transport succeeded")
	}

	transport = &Transport{}

	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("transport without provider succeeded")
	}

	transport.Provider = New().TokenURL("https://auth.example.test/oauth/token").Must()

	if _, err := transport.RoundTrip(nil); err == nil {
		t.Fatal("transport accepted nil request")
	}
}

var _ http.RoundTripper = roundTripFunc(nil)
