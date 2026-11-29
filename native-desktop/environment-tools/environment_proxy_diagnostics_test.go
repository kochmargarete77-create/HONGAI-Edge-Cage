package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestEnvironmentProbeDiagnosticTypedErrorsStayRedacted(t *testing.T) {
	certificate := &x509.Certificate{Subject: pkix.Name{CommonName: "PRIVATE_TEST_CERTIFICATE_NAME"}}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"proxy-auth", environmentProbeFailure{"PROBE_PROXY_AUTH_REQUIRED"}, "PROBE_PROXY_AUTH_REQUIRED"},
		{"unknown-fixed-code", environmentProbeFailure{"PRIVATE_NOT_APPROVED_CODE"}, "PROXY_OR_TRACE_UNAVAILABLE"},
		{"cancelled", context.Canceled, "PROBE_OPERATION_CANCELLED"},
		{"deadline", context.DeadlineExceeded, "PROBE_REQUEST_TIMEOUT"},
		{"untrusted-ca", x509.UnknownAuthorityError{Cert: certificate}, "PROBE_TLS_TRUST_REVIEW_REQUIRED"},
		{"wrong-name", x509.HostnameError{Certificate: certificate, Host: "PRIVATE_TEST_HOST"}, "PROBE_TLS_NAME_REVIEW_REQUIRED"},
		{"outside-validity", x509.CertificateInvalidError{Cert: certificate, Reason: x509.Expired}, "PROBE_TLS_VALIDITY_REVIEW_REQUIRED"},
		{"other-invalid-cert", x509.CertificateInvalidError{Cert: certificate, Reason: x509.IncompatibleUsage}, "PROBE_TLS_CERTIFICATE_REVIEW_REQUIRED"},
		{"platform-verification", &tls.CertificateVerificationError{Err: errors.New("PRIVATE_PLATFORM_TRUST_ERROR")}, "PROBE_TLS_CERTIFICATE_REVIEW_REQUIRED"},
		{"dns", &net.DNSError{Err: "PRIVATE_DNS_DETAIL", Name: "PRIVATE_HOST"}, "PROBE_DNS_LOOKUP_FAILED"},
		{"refused", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, "PROBE_PROXY_CONNECTION_REFUSED"},
		{"network-timeout", &net.DNSError{IsTimeout: true}, "PROBE_DNS_LOOKUP_FAILED"},
		{"bad-tls-record", tls.RecordHeaderError{Msg: "PRIVATE_TLS_DETAIL"}, "PROBE_TLS_PROTOCOL_REVIEW_REQUIRED"},
		{"unclassified", errors.New("PRIVATE_ERROR http://user:password@127.0.0.1/?token=private"), "PROXY_OR_TRACE_UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := &url.Error{Op: "Get", URL: "https://PRIVATE_URL/?token=PRIVATE", Err: tc.err}
			got := environmentProbeErrorCode(wrapped)
			if got != tc.want || strings.Contains(got, "PRIVATE") || environmentSupportCode(got) != got {
				t.Fatal("typed diagnostic was wrong, unlisted, or disclosed an error detail")
			}
		})
	}
}

func TestEnvironmentProbeDiagnosticConnectResponsesNeverFallback(t *testing.T) {
	for _, status := range []int{407, 403, 502} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var connects atomic.Int32
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "CONNECT" || r.Host != "www.cloudflare.com:443" {
					t.Error("probe contacted an unexpected target or transport")
				}
				connects.Add(1)
				w.Header().Set("Proxy-Authenticate", `Basic realm="PRIVATE_REALM"`)
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "PRIVATE_PROXY_BODY")
			}))
			defer proxy.Close()
			t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
			t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
			t.Setenv("NO_PROXY", "*")
			cfg := fixtureSettings()
			cfg.ProxyURL = proxy.URL
			result, err := probeEnvironmentProxy(context.Background(), cfg)
			want := "PROBE_PROXY_CONNECT_REJECTED"
			if status == 407 {
				want = "PROBE_PROXY_AUTH_REQUIRED"
			}
			if err != nil || result.Status != want || connects.Load() != 1 || result.Matched || result.DirectFallback || result.Samples != 0 {
				t.Fatal("proxy failure classification or explicit-proxy boundary changed")
			}
		})
	}
}

func TestEnvironmentProbeDiagnosticCancellationDoesNotConnect(t *testing.T) {
	var calls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(502) }))
	defer proxy.Close()
	cfg := fixtureSettings()
	cfg.ProxyURL = proxy.URL
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := probeEnvironmentProxy(ctx, cfg)
	if err != nil || result.Status != "PROBE_OPERATION_CANCELLED" || result.Matched || result.DirectFallback || calls.Load() != 0 {
		t.Fatal("cancelled trace probe connected or changed its boundary")
	}
}

// A self-owned TLS endpoint has the trace host's SAN but is intentionally not in
// system roots. The local CONNECT fixture tunnels only to this exact listener.
// No Internet endpoint, installed root certificate, or host proxy is touched.
func TestEnvironmentProbeDiagnosticUntrustedTLSIsNotBypassed(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "SELF_OWNED_FIXTURE"}, DNSNames: []string{"www.cloudflare.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var bodies atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { bodies.Add(1); _, _ = io.WriteString(w, "PRIVATE_BODY") }))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	target.Config.ErrorLog = log.New(io.Discard, "", 0)
	target.StartTLS()
	defer target.Close()
	var tunnels atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "www.cloudflare.com:443" {
			w.WriteHeader(403)
			return
		}
		upstream, err := net.DialTimeout("tcp", target.Listener.Addr().String(), time.Second)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer upstream.Close()
		client, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_ = client.SetDeadline(time.Now().Add(4 * time.Second))
		_ = upstream.SetDeadline(time.Now().Add(4 * time.Second))
		_, _ = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		if buffer.Flush() != nil {
			return
		}
		tunnels.Add(1)
		done := make(chan struct{})
		go func() { _, _ = io.Copy(upstream, buffer); _ = upstream.Close(); close(done) }()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
		<-done
	}))
	defer proxy.Close()
	cfg := fixtureSettings()
	cfg.ProxyURL = proxy.URL
	result, err := probeEnvironmentProxy(context.Background(), cfg)
	if err != nil || result.Status != "PROBE_TLS_TRUST_REVIEW_REQUIRED" || result.Matched || result.DirectFallback || tunnels.Load() != 1 || bodies.Load() != 0 {
		t.Fatal("untrusted TLS was not refused through the approved local probe path")
	}
}
