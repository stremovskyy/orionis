/*
 * MIT License
 *
 * Copyright (c) 2022-2026 Anton Stremovskyy <stremovskyy@me.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

package client

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/stremovskyy/orionis"
)

var errRedirectOrigin = errors.New("orionis client: authenticated redirect must stay on the same origin")

type Transport struct {
	Base     http.RoundTripper
	Provider *Provider
	Audience string
	Scopes   []string
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t == nil || t.Provider == nil {
		return nil, errors.New("orionis transport: provider is nil")
	}

	if req == nil || req.URL == nil {
		return nil, errors.New("orionis transport: request and URL are required")
	}

	if previous := req.Response; previous != nil &&
		(previous.Request == nil || !sameOrigin(previous.Request.URL, req.URL)) {
		return nil, errRedirectOrigin
	}

	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}

	cloned := req.Clone(req.Context())

	if err := t.Provider.AuthorizeRequest(req.Context(), cloned, t.Audience, t.Scopes); err != nil {
		return nil, err
	}

	response, err := base.RoundTrip(cloned)
	if response != nil {
		// The next redirect uses this URL to check the origin. Keep the
		// injected Authorization header out of the caller's response.
		response.Request = req
	}

	return response, err
}

func sameOrigin(from, to *url.URL) bool {
	return from != nil && to != nil && from.Opaque == "" && to.Opaque == "" &&
		(from.Scheme == "http" || from.Scheme == "https") && from.Scheme == to.Scheme &&
		from.Hostname() != "" && strings.EqualFold(from.Hostname(), to.Hostname()) &&
		originPort(from) == originPort(to)
}

func originPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}

	if u.Scheme == "https" {
		return "443"
	}

	return "80"
}

func NewHTTPClient(base *http.Client, provider *Provider, audience string, scopes []string) *http.Client {
	if base == nil {
		base = http.DefaultClient
	}

	copyClient := *base
	copyClient.Transport = &Transport{
		Base:     base.Transport,
		Provider: provider,
		Audience: audience,
		Scopes:   orionis.NormalizeScopes(scopes),
	}

	return &copyClient
}
