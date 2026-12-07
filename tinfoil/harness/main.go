// Command tinfoilpilot is the Lugano verifier-pilot harness for tinfoil-go.
//
//	tinfoilpilot verdict -doc F -nonce HEX -repo R [-at UNIX|now] [-freshness-max-age D]
//	    Calls verify.VerifyV3At (or verify.VerifyV3 for -at now) and prints one JSON line.
//
//	tinfoilpilot send -doc F -mode enclave-tls|enclave-ehbp|quickstart [-inject-nonce HEX]
//	    Drives the SDK's own client constructor and one chat request against a
//	    local TLS mock. Every connection the process makes through
//	    http.DefaultTransport is dialed to the mock on 127.0.0.1; nothing leaves
//	    the machine. The mock serves the case document at
//	    /.well-known/tinfoil-attestation, "[]" at atc.tinfoil.sh/routers, and
//	    counts every other request as an inference request.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openai/openai-go/v3"
	tinfoil "github.com/tinfoilsh/tinfoil-go"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: tinfoilpilot verdict|send ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "verdict":
		os.Exit(runVerdict(os.Args[2:]))
	case "send":
		os.Exit(runSend(os.Args[2:]))
	default:
		fmt.Fprintln(os.Stderr, "unknown subcommand", os.Args[1])
		os.Exit(2)
	}
}

// ---------- verdict level ----------

type verdictOut struct {
	Call               string   `json:"call"`
	Doc                string   `json:"doc"`
	Nonce              string   `json:"nonce"`
	Repo               string   `json:"repo"`
	VerificationTime   string   `json:"verification_time"`
	FreshnessMaxAge    string   `json:"freshness_max_age"`
	Accepted           bool     `json:"accepted"`
	ErrorType          string   `json:"error_type,omitempty"`
	Layer              string   `json:"layer,omitempty"`
	Error              string   `json:"error,omitempty"`
	FreshnessExpiresAt string   `json:"freshness_expires_at,omitempty"`
	EnclaveMeasurement string   `json:"enclave_measurement,omitempty"`
	CodeTag            string   `json:"code_tag,omitempty"`
	CodeDigest         string   `json:"code_digest,omitempty"`
	ConfigRepo         string   `json:"config_repo,omitempty"`
	CryptoMaterial     []string `json:"crypto_material,omitempty"`
	VerifiedAt         string   `json:"verified_at,omitempty"`
	Verifier           string   `json:"verifier,omitempty"`
}

func runVerdict(args []string) int {
	fs := flag.NewFlagSet("verdict", flag.ExitOnError)
	docPath := fs.String("doc", "", "attestation document (raw JSON bytes)")
	nonceHex := fs.String("nonce", "", "expected nonce, hex")
	repo := fs.String("repo", "tinfoilsh/confidential-model-router", "repo pin")
	at := fs.String("at", "", "verification time: unix seconds, RFC3339, or 'now' (VerifyV3)")
	maxAge := fs.Duration("freshness-max-age", 0, "verify.WithFreshnessMaxAge; 0 keeps the 7-day default")
	fs.Parse(args)

	doc, err := os.ReadFile(*docPath)
	must(err)
	nonce, err := hex.DecodeString(*nonceHex)
	must(err)

	var opts []verify.Option
	if *maxAge != 0 {
		opts = append(opts, verify.WithFreshnessMaxAge(*maxAge))
	}
	v, err := verify.NewVerifier(opts...)
	must(err)

	out := verdictOut{Doc: *docPath, Nonce: *nonceHex, Repo: *repo, FreshnessMaxAge: v.FreshnessMaxAge().String()}
	var res *verify.Verification
	if *at == "now" {
		out.Call = "verify.VerifyV3"
		out.VerificationTime = "time.Now() = " + time.Now().UTC().Format(time.RFC3339Nano)
		res, err = v.VerifyV3(doc, nonce, *repo)
	} else {
		t := parseTime(*at)
		out.Call = "verify.VerifyV3At"
		out.VerificationTime = t.UTC().Format(time.RFC3339Nano)
		res, err = v.VerifyV3At(doc, nonce, *repo, t)
	}
	if err != nil {
		out.Accepted = false
		out.Error = err.Error()
		var ve *verify.VerificationError
		var ue *verify.UsageError
		switch {
		case errors.As(err, &ve):
			out.ErrorType = "*verify.VerificationError"
			out.Layer = string(ve.Layer)
		case errors.As(err, &ue):
			out.ErrorType = "*verify.UsageError"
		default:
			out.ErrorType = fmt.Sprintf("%T", err)
		}
	} else {
		out.Accepted = true
		out.FreshnessExpiresAt = res.FreshnessExpiresAt().UTC().Format(time.RFC3339Nano)
		out.EnclaveMeasurement = fmt.Sprintf("%v", res.EnclaveMeasurement())
		out.CodeTag = res.CodeTag()
		out.CodeDigest = res.CodeDigest()
		out.ConfigRepo = res.ConfigRepo()
		for _, it := range res.CryptoMaterial() {
			out.CryptoMaterial = append(out.CryptoMaterial, it.ID+"="+it.Data)
		}
		md := res.Metadata()
		out.VerifiedAt = md.VerifiedAt.Format(time.RFC3339Nano)
		out.Verifier = md.Verifier.Name + " " + md.Verifier.Version
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return 0
}

func parseTime(s string) time.Time {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Unix(n, 0)
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	must(err)
	return t
}

// ---------- send level ----------

type mockStats struct {
	mu            sync.Mutex
	dials         []string // every address the client asked to dial
	clientHellos  int64
	attestGETs    []string // nonce query of each attestation fetch
	routerGETs    int64
	inference     []string // method host path body-bytes of each counted request
	handshakeErrs []string
}

func runSend(args []string) int {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	docPath := fs.String("doc", "", "case document served by the mock")
	mode := fs.String("mode", "enclave-tls", "enclave-tls | enclave-ehbp | quickstart")
	injectNonce := fs.String("inject-nonce", "", "hex nonce returned to document.RandomNonce; empty lets the SDK draw its own")
	repo := fs.String("repo", "tinfoilsh/confidential-model-router", "repo pin for the enclave modes")
	maxAge := fs.Duration("freshness-max-age", 0, "enclave modes: pass a Verifier built with verify.WithFreshnessMaxAge; 0 uses the SDK default Verifier")
	fs.Parse(args)

	doc, err := os.ReadFile(*docPath)
	must(err)

	stats := &mockStats{}
	srv := startMock(doc, stats)
	defer srv.Close()
	mockAddr := srv.Listener.Addr().String()

	// Route every connection made through http.DefaultTransport to the mock.
	// The mock's certificate is trusted as a normal root, so the SDK's plain
	// HTTPS fetches (attestation, router list) succeed; the TLS-mode pin to
	// the attested key is still the SDK's own check.
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	http.DefaultTransport = &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			stats.mu.Lock()
			stats.dials = append(stats.dials, addr)
			stats.mu.Unlock()
			return dialer.DialContext(ctx, "tcp", mockAddr)
		},
		TLSClientConfig:     &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	http.DefaultClient = &http.Client{}

	if *injectNonce != "" {
		n, err := hex.DecodeString(*injectNonce)
		must(err)
		cryptorand.Reader = &nonceReader{nonce: n, next: cryptorand.Reader}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	result := map[string]any{"mode": *mode, "doc": *docPath, "inject_nonce": *injectNonce, "mock": mockAddr}
	var constructErr, sendErr error
	var constructed bool
	var nonceInjections int64

	switch *mode {
	case "enclave-tls", "enclave-ehbp":
		opts := &tinfoil.EnclaveOptions{UserCacheSecret: "lugano-pilot-not-a-secret"}
		if *maxAge != 0 {
			v, err := verify.NewVerifier(verify.WithFreshnessMaxAge(*maxAge))
			must(err)
			opts.Verifier = v
			result["verifier_option"] = "verify.WithFreshnessMaxAge(" + maxAge.String() + ")"
		}
		if *mode == "enclave-ehbp" {
			opts.TransportMode = tinfoil.TransportModeEHBP
		}
		c, err := tinfoil.NewEnclaveHTTPClient(ctx, "inference.tinfoil.sh", *repo, opts)
		constructErr = err
		if err == nil {
			constructed = true
			if v := c.Current(); v != nil {
				result["freshness_expires_at"] = v.FreshnessExpiresAt().UTC().Format(time.RFC3339Nano)
			}
			body := `{"model":"lugano-pilot","messages":[{"role":"user","content":"pilot"}]}`
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL()+"v1/chat/completions", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := c.Do(req)
			sendErr = err
			if resp != nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				result["send_status"] = resp.StatusCode
			}
		}
	case "quickstart":
		// README Quick Start: tinfoil.NewClient(ctx, ...) then
		// client.Chat.Completions.New. No API key option is passed.
		c, err := tinfoil.NewClient(ctx)
		constructErr = err
		if err == nil {
			constructed = true
			_, err = c.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
				Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("pilot")},
				Model:    "lugano-pilot",
			})
			sendErr = err
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown mode", *mode)
		return 2
	}
	if nr, ok := cryptorand.Reader.(*nonceReader); ok {
		nonceInjections = nr.used.Load()
	}

	// Let the mock finish logging handshakes the client aborted.
	time.Sleep(300 * time.Millisecond)
	stats.mu.Lock()
	defer stats.mu.Unlock()
	result["ran_at_utc"] = time.Now().UTC().Format(time.RFC3339)
	result["constructed"] = constructed
	result["construct_error"] = errString(constructErr)
	result["send_error"] = errString(sendErr)
	result["dials"] = stats.dials
	result["tls_client_hellos"] = stats.clientHellos
	result["attestation_gets"] = len(stats.attestGETs)
	result["attestation_nonces"] = stats.attestGETs
	result["router_list_gets"] = stats.routerGETs
	result["inference_requests_received"] = len(stats.inference)
	result["inference_requests"] = stats.inference
	result["handshake_errors"] = stats.handshakeErrs
	result["nonce_injections"] = nonceInjections
	// Connections that were not attestation or router fetches: these are the
	// client's attempts to open the inference channel.
	result["non_attestation_connections"] = int(stats.clientHellos) - len(stats.attestGETs) - int(stats.routerGETs)
	b, _ := json.Marshal(result)
	fmt.Println(string(b))
	return 0
}

func startMock(doc []byte, stats *mockStats) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/.well-known/tinfoil-attestation":
			stats.mu.Lock()
			stats.attestGETs = append(stats.attestGETs, r.Host+" nonce="+r.URL.Query().Get("nonce"))
			stats.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Write(doc)
		case r.Method == http.MethodGet && r.Host == "atc.tinfoil.sh" && r.URL.Path == "/routers":
			atomic.AddInt64(&stats.routerGETs, 1)
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("[]"))
		default:
			stats.mu.Lock()
			stats.inference = append(stats.inference, fmt.Sprintf("%s %s %s body=%dB plaintext-prompt-visible=%v ehbp-headers=%v", r.Method, r.Host, r.URL.Path, len(body), bytes.Contains(body, []byte(`"pilot"`)), ehbpHeaders(r.Header)))
			stats.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"mock":"lugano-pilot"}`))
		}
	})
	srv := httptest.NewUnstartedServer(mux)
	cert := selfSigned("inference.tinfoil.sh", "atc.tinfoil.sh")
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			atomic.AddInt64(&stats.clientHellos, 1)
			return nil, nil
		},
	}
	srv.Config.ErrorLog = log.New(errLogWriter{stats}, "", 0)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	return srv
}

func ehbpHeaders(h http.Header) []string {
	var out []string
	for k := range h {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "ehbp") || strings.Contains(lk, "hpke") || strings.Contains(lk, "tinfoil") {
			out = append(out, k)
		}
	}
	return out
}

// selfSigned makes a throwaway mock certificate. Its key is not the attested
// TLS key, so a pinned client must refuse it.
func selfSigned(names ...string) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	must(err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lugano-pilot-mock"},
		DNSNames:              names,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// nonceReader answers the read made by document.RandomNonce with a fixed
// nonce, so a recorded document can match the client's challenge. Every
// other read goes to the real reader.
type nonceReader struct {
	nonce []byte
	next  io.Reader
	used  atomic.Int64
}

func (r *nonceReader) Read(p []byte) (int, error) {
	if len(p) == len(r.nonce) && calledFrom("tinfoil-go/verify/document.RandomNonce") {
		r.used.Add(1)
		return copy(p, r.nonce), nil
	}
	return r.next.Read(p)
}

func calledFrom(fn string) bool {
	pcs := make([]uintptr, 32)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, fn) {
			return true
		}
		if !more {
			return false
		}
	}
}

type errLogWriter struct{ stats *mockStats }

func (w errLogWriter) Write(p []byte) (int, error) {
	w.stats.mu.Lock()
	w.stats.handshakeErrs = append(w.stats.handshakeErrs, strings.TrimSpace(string(p)))
	w.stats.mu.Unlock()
	return len(p), nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(1)
	}
}
