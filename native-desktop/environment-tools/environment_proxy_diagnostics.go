package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"syscall"
	"time"
)

// These codes describe the approved trace probe only. They do not identify an
// account restriction, a DNS leak, or the behavior of another application's SDK.
// Never export err.Error(), URLs, certificates, response bodies or proxy headers.
type environmentProbeFailure struct{ code string }

func (e environmentProbeFailure) Error() string { return e.code }

func environmentProbeTransport(proxy *url.URL) *http.Transport {
	return &http.Transport{
		Proxy:                  http.ProxyURL(proxy),
		DialContext:            (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
		TLSHandshakeTimeout:    6 * time.Second,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16384,
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, response *http.Response) error {
			if response == nil {
				return environmentProbeFailure{"PROBE_PROXY_RESPONSE_INVALID"}
			}
			if response.StatusCode == http.StatusProxyAuthRequired {
				return environmentProbeFailure{"PROBE_PROXY_AUTH_REQUIRED"}
			}
			if response.StatusCode != http.StatusOK {
				return environmentProbeFailure{"PROBE_PROXY_CONNECT_REJECTED"}
			}
			return nil
		},
	}
}

func environmentProbeErrorCode(err error) string {
	var fixed environmentProbeFailure
	if errors.As(err, &fixed) {
		switch fixed.code {
		case "PROBE_PROXY_RESPONSE_INVALID", "PROBE_PROXY_AUTH_REQUIRED", "PROBE_PROXY_CONNECT_REJECTED":
			return fixed.code
		}
	}
	if errors.Is(err, context.Canceled) {
		return "PROBE_OPERATION_CANCELLED"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "PROBE_REQUEST_TIMEOUT"
	}
	var authority x509.UnknownAuthorityError
	if errors.As(err, &authority) {
		return "PROBE_TLS_TRUST_REVIEW_REQUIRED"
	}
	var name x509.HostnameError
	if errors.As(err, &name) {
		return "PROBE_TLS_NAME_REVIEW_REQUIRED"
	}
	var certificate x509.CertificateInvalidError
	if errors.As(err, &certificate) {
		if certificate.Reason == x509.Expired {
			return "PROBE_TLS_VALIDITY_REVIEW_REQUIRED"
		}
		return "PROBE_TLS_CERTIFICATE_REVIEW_REQUIRED"
	}
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		return "PROBE_TLS_CERTIFICATE_REVIEW_REQUIRED"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "PROBE_DNS_LOOKUP_FAILED"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "PROBE_PROXY_CONNECTION_REFUSED"
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return "PROBE_NETWORK_TIMEOUT"
	}
	var record tls.RecordHeaderError
	if errors.As(err, &record) {
		return "PROBE_TLS_PROTOCOL_REVIEW_REQUIRED"
	}
	return "PROXY_OR_TRACE_UNAVAILABLE"
}
