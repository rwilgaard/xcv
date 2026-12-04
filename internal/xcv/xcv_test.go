package xcv

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testSerialSeq is a monotonically increasing counter used to guarantee unique
// serial numbers across all in-process certificate generations.
var testSerialSeq atomic.Int64

func nextSerial() *big.Int {
	return big.NewInt(testSerialSeq.Add(1))
}

// signCert signs tmpl with a fresh key, using parent/parentKey as issuer
// (self-signed if parent is nil), and returns the parsed cert and its key.
func signCert(t *testing.T, tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if parent == nil {
		parent = tmpl
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create certificate %s: %v", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate %s: %v", tmpl.Subject.CommonName, err)
	}
	return cert, key
}

// makeCert creates a certificate signed by parent (or self-signed if parent is nil).
func makeCert(t *testing.T, cn string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         isCA,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if isCA {
		tmpl.BasicConstraintsValid = true
	}
	return signCert(t, tmpl, parent, parentKey)
}

// writePEM writes a slice of certs as a PEM bundle to a temp file, returning its path.
func writePEM(t *testing.T, certs []*x509.Certificate) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "*.pem")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			t.Errorf("close temp file: %v", cerr)
		}
	}()
	for _, c := range certs {
		if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			t.Fatalf("encode pem: %v", err)
		}
	}
	return f.Name()
}

// writeKeyPEM writes an ECDSA private key as PKCS#8 PEM to a temp file.
func writeKeyPEM(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	f, err := os.CreateTemp(t.TempDir(), "*.key.pem")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			t.Errorf("close temp file: %v", cerr)
		}
	}()
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		t.Fatalf("encode pem: %v", err)
	}
	return f.Name()
}

func TestValidate(t *testing.T) {
	root, rootKey := makeCert(t, "Test Root CA", true, nil, nil)
	inter, interKey := makeCert(t, "Test Intermediate CA", true, root, rootKey)
	leaf, _ := makeCert(t, "Test Leaf", false, root, rootKey)
	interLeaf, _ := makeCert(t, "Test Leaf", false, inter, interKey)
	selfSignedLeaf, _ := makeCert(t, "Self-Signed Leaf", false, nil, nil)

	tests := []struct {
		name       string
		certs      []*x509.Certificate
		opts       ValidateOptions
		wantPassed bool
		wantRoot   bool
	}{
		{
			name:       "valid chain leaf then root",
			certs:      []*x509.Certificate{leaf, root},
			wantPassed: true,
			wantRoot:   true,
		},
		{
			name:       "valid chain root then leaf (wrong order)",
			certs:      []*x509.Certificate{root, leaf},
			wantPassed: false, // physical order check fails
			wantRoot:   true,
		},
		{
			name:       "self-signed only",
			certs:      []*x509.Certificate{root},
			wantPassed: true, // self-signed root: no chain to walk, cert is structurally valid
			wantRoot:   true,
		},
		{
			name:       "leaf and intermediate without root",
			certs:      []*x509.Certificate{interLeaf, inter},
			wantPassed: true,
		},
		{
			name:       "leaf only",
			certs:      []*x509.Certificate{interLeaf},
			wantPassed: true,
		},
		{
			name:       "require root, root missing",
			certs:      []*x509.Certificate{interLeaf, inter},
			opts:       ValidateOptions{RequireRoot: true},
			wantPassed: false,
		},
		{
			name:       "self-signed leaf",
			certs:      []*x509.Certificate{selfSignedLeaf},
			wantPassed: true,
		},
		{
			name:       "require root, self-signed leaf is not a root",
			certs:      []*x509.Certificate{selfSignedLeaf},
			opts:       ValidateOptions{RequireRoot: true},
			wantPassed: false,
		},
		{
			name:       "require root, root present",
			certs:      []*x509.Certificate{interLeaf, inter, root},
			opts:       ValidateOptions{RequireRoot: true},
			wantPassed: true,
			wantRoot:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := writePEM(t, tc.certs)
			r, err := Validate(t.Context(), path, tc.opts)
			if err != nil {
				t.Fatalf("Validate returned error: %v", err)
			}
			if r.Passed != tc.wantPassed {
				t.Errorf("Passed = %v, want %v; FailReasons = %v", r.Passed, tc.wantPassed, r.FailReasons)
			}
			if r.RootPresent != tc.wantRoot {
				t.Errorf("RootPresent = %v, want %v", r.RootPresent, tc.wantRoot)
			}
		})
	}
}

func TestRenderValidationResult_Notes(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	inter, interKey := makeCert(t, "Intermediate CA", true, root, rootKey)
	leaf, _ := makeCert(t, "Leaf", false, inter, interKey)
	selfSignedLeaf, _ := makeCert(t, "Self-Signed Leaf", false, nil, nil)
	unrelated, _ := makeCert(t, "Unrelated", true, nil, nil)

	const (
		rootNote = "Note: no root certificate in file"
		noIssuer = "No issuer certificate in the chain"
	)
	tests := []struct {
		name         string
		certs        []*x509.Certificate
		opts         ValidateOptions
		wantRootNote bool
		wantNoIssuer bool
	}{
		{name: "full chain", certs: []*x509.Certificate{leaf, inter, root}},
		{name: "no root", certs: []*x509.Certificate{leaf, inter}, wantRootNote: true},
		{name: "leaf only", certs: []*x509.Certificate{leaf}, wantRootNote: true, wantNoIssuer: true},
		{name: "self-signed leaf", certs: []*x509.Certificate{selfSignedLeaf}, wantNoIssuer: true},
		// Fails on order, so the reasons carry it; the chain is still one cert long.
		{name: "leaf with unrelated cert", certs: []*x509.Certificate{leaf, unrelated}, wantNoIssuer: true},
		{name: "require root, no root", certs: []*x509.Certificate{leaf, inter}, opts: ValidateOptions{RequireRoot: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Validate(t.Context(), writePEM(t, tc.certs), tc.opts)
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			out := stripANSI(renderValidationResult(r, 80))
			if got := strings.Contains(out, rootNote); got != tc.wantRootNote {
				t.Errorf("root note present = %v, want %v", got, tc.wantRootNote)
			}
			if got := strings.Contains(out, noIssuer); got != tc.wantNoIssuer {
				t.Errorf("no-issuer detail present = %v, want %v", got, tc.wantNoIssuer)
			}
		})
	}
}

func TestIsSelfSigned(t *testing.T) {
	root, rootKey := makeCert(t, "Same Name", true, nil, nil)
	// Same subject and issuer as root, but signed by root's key rather than its own.
	selfIssued, _ := makeCert(t, "Same Name", true, root, rootKey)
	selfSignedLeaf, _ := makeCert(t, "Self-Signed Leaf", false, nil, nil)
	leaf, _ := makeCert(t, "Leaf", false, root, rootKey)

	tests := []struct {
		name string
		cert *x509.Certificate
		want bool
	}{
		{"root", root, true},
		{"self-signed leaf", selfSignedLeaf, true},
		{"self-issued with another key", selfIssued, false},
		{"leaf", leaf, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isSelfSigned(tc.cert); got != tc.want {
				t.Errorf("isSelfSigned = %v, want %v", got, tc.want)
			}
		})
	}

	r, err := Validate(t.Context(), writePEM(t, []*x509.Certificate{selfIssued}), ValidateOptions{RequireRoot: true})
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if r.RootPresent || r.Passed {
		t.Errorf("self-issued cert accepted as root: RootPresent=%v Passed=%v", r.RootPresent, r.Passed)
	}
}

func TestValidate_NoSuchFile(t *testing.T) {
	_, err := Validate(t.Context(), filepath.Join(t.TempDir(), "nonexistent.pem"), ValidateOptions{})
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestValidate_EmptyFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "*.pem")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close temp file: %v", err)
	}
	_, err = Validate(t.Context(), f.Name(), ValidateOptions{})
	if err == nil {
		t.Fatal("expected error for empty PEM file, got nil")
	}
}

func TestStripANSI(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	leaf, _ := makeCert(t, "Leaf", false, root, rootKey)
	path := writePEM(t, []*x509.Certificate{leaf, root})
	r, err := Validate(t.Context(), path, ValidateOptions{})
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}

	// Confirm the renderer actually emits ANSI — makes the strip check meaningful.
	withColor := renderValidationResult(r, 80)
	if !strings.Contains(withColor, "\033[") {
		t.Fatal("expected ANSI escape codes in colored render, but found none")
	}
	if stripped := stripANSI(withColor); strings.Contains(stripped, "\033[") {
		t.Error("stripANSI left escape codes behind")
	}
}

func TestVerifyChain_InvalidSignature(t *testing.T) {
	root1, _ := makeCert(t, "Root 1", true, nil, nil)
	root2, root2Key := makeCert(t, "Root 2", true, nil, nil)
	// leaf signed by root2 but chain presents root1 as parent
	leaf, _ := makeCert(t, "Leaf", false, root2, root2Key)
	err := verifyChain([]*x509.Certificate{leaf, root1})
	if err == nil {
		t.Fatal("expected signature error, got nil")
	}
}

func TestValidate_ExpiredCert(t *testing.T) {
	cert, _ := signCert(t, &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: "Expired Root"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(-time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, nil)
	path := writePEM(t, []*x509.Certificate{cert})
	r, err := Validate(t.Context(), path, ValidateOptions{})
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if r.Passed {
		t.Error("expected Passed=false for expired cert, got true")
	}
	if len(r.Statuses) == 0 || !r.Statuses[0].Expired {
		t.Error("expected Expired=true in status")
	}
}

func TestValidate_ExtraUnrelatedCert(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	leaf, _ := makeCert(t, "Leaf", false, root, rootKey)
	unrelated, _ := makeCert(t, "Unrelated", true, nil, nil)
	// file has leaf + root + unrelated — order check should fail
	path := writePEM(t, []*x509.Certificate{leaf, root, unrelated})
	r, err := Validate(t.Context(), path, ValidateOptions{})
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if r.Passed {
		t.Error("expected Passed=false for extra cert, got true")
	}
	// The stray self-signed cert also signs nothing, but the longer chain wins.
	var got []string
	for _, c := range r.Ordered {
		got = append(got, c.SubjectCN)
	}
	if want := []string{"Leaf", "Root CA"}; !slices.Equal(got, want) {
		t.Errorf("Ordered = %v, want %v", got, want)
	}
}

// TestRenderers smoke-tests every renderer against a valid root+leaf fixture:
// no panics, and each produces its expected page. renderValidationResult is
// covered by TestStripANSI.
func TestRenderers(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	leaf, leafKey := makeCert(t, "example.com", false, root, rootKey)
	chainPEM := writePEM(t, []*x509.Certificate{leaf, root})

	show, err := Show(chainPEM)
	if err != nil {
		t.Fatalf("Show: %v", err)
	}
	diff, err := Diff(chainPEM, chainPEM)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	match, err := Match(writePEM(t, []*x509.Certificate{leaf}), writeKeyPEM(t, leafKey))
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	details := buildCertDetails([]*x509.Certificate{leaf, root}, []string{"", ""})
	check := &CheckResult{
		Host:        "example.com",
		Port:        443,
		Certs:       details,
		Ordered:     details,
		Statuses:    computeCertStatuses(details),
		Order:       OrderCheckResult{Correct: true},
		RootPresent: true,
		Passed:      true,
	}

	tests := []struct {
		name   string
		render func(width int) string
		want   string
	}{
		{"show", func(w int) string { return renderShowResult(show, w) }, "Certificate Inspector"},
		{"diff", func(w int) string { return renderDiffResult(diff, w) }, "Certificate Chain Comparison"},
		{"check", func(w int) string { return renderCheckResult(check, w) }, "TLS Certificate Check"},
		{"match", func(w int) string { return renderMatchResult(match, w) }, "Certificate Key Match"},
		{"short show", func(int) string { return renderShortShowResult(show) }, "2 certificate(s)"},
		{"short check", func(int) string { return renderShortCheckResult(check) }, "example.com:443  PASS"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if out := stripANSI(tc.render(80)); !strings.Contains(out, tc.want) {
				t.Errorf("output missing %q", tc.want)
			}
		})
	}
}

func TestDiff(t *testing.T) {
	root, rootKey := makeCert(t, "Test Root CA", true, nil, nil)
	leaf1, _ := makeCert(t, "Test Leaf", false, root, rootKey)
	leaf2, _ := makeCert(t, "Test Leaf", false, root, rootKey)    // renewed: same CN, different serial
	leaf3, _ := makeCert(t, "Test Leaf V2", false, root, rootKey) // different CN

	tests := []struct {
		name           string
		newCerts       []*x509.Certificate
		oldCerts       []*x509.Certificate
		wantLeafStatus PositionStatus
		wantRootStatus PositionStatus
	}{
		{
			name:           "leaf renewed",
			newCerts:       []*x509.Certificate{leaf2, root},
			oldCerts:       []*x509.Certificate{leaf1, root},
			wantLeafStatus: StatusRenewed,
			wantRootStatus: StatusIdentical,
		},
		{
			name:           "identical chains",
			newCerts:       []*x509.Certificate{leaf1, root},
			oldCerts:       []*x509.Certificate{leaf1, root},
			wantLeafStatus: StatusIdentical,
			wantRootStatus: StatusIdentical,
		},
		{
			name:           "different leaf CN",
			newCerts:       []*x509.Certificate{leaf1, root},
			oldCerts:       []*x509.Certificate{leaf3, root},
			wantLeafStatus: StatusDifferent,
			wantRootStatus: StatusIdentical,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fileNew := writePEM(t, tc.newCerts)
			fileOld := writePEM(t, tc.oldCerts)
			r, err := Diff(fileOld, fileNew)
			if err != nil {
				t.Fatalf("Diff returned error: %v", err)
			}
			if len(r.Positions) < 2 {
				t.Fatalf("expected at least 2 positions, got %d", len(r.Positions))
			}
			if r.Positions[0].Status != tc.wantLeafStatus {
				t.Errorf("leaf status = %v, want %v", r.Positions[0].Status, tc.wantLeafStatus)
			}
			if r.Positions[1].Status != tc.wantRootStatus {
				t.Errorf("root status = %v, want %v", r.Positions[1].Status, tc.wantRootStatus)
			}
		})
	}
}

func TestShow(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	leaf, _ := makeCert(t, "Leaf", false, root, rootKey)

	tests := []struct {
		name      string
		certs     []*x509.Certificate
		wantCount int
	}{
		{"single root", []*x509.Certificate{root}, 1},
		{"leaf and root", []*x509.Certificate{leaf, root}, 2},
		{"root then leaf (wrong order in file)", []*x509.Certificate{root, leaf}, 2},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := writePEM(t, tc.certs)
			r, err := Show(path)
			if err != nil {
				t.Fatalf("Show returned error: %v", err)
			}
			if len(r.Certs) != tc.wantCount {
				t.Errorf("len(Certs) = %d, want %d", len(r.Certs), tc.wantCount)
			}
			if r.Path != path {
				t.Errorf("Path = %q, want %q", r.Path, path)
			}
		})
	}
}

// Not parallel: swaps os.Stdin.
func TestShowFromStdin(t *testing.T) {
	root, _ := makeCert(t, "Stdin Root", true, nil, nil)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = old })

	go func() {
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
		_ = w.Close()
	}()

	res, err := Show("-")
	if err != nil {
		t.Fatalf("Show(-): %v", err)
	}
	if res.Path != "(stdin)" {
		t.Errorf("Path = %q, want %q", res.Path, "(stdin)")
	}
	if len(res.Certs) != 1 {
		t.Errorf("got %d certs, want 1", len(res.Certs))
	}
}

// Not parallel: swaps os.Stdin.
func TestMatchFromStdin(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	leaf, leafKey := makeCert(t, "example.com", false, root, rootKey)

	certPEM := writePEM(t, []*x509.Certificate{leaf})

	der, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = old })

	go func() {
		_ = pem.Encode(w, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
		_ = w.Close()
	}()

	res, err := Match("-", certPEM)
	if err != nil {
		t.Fatalf("Match(-,cert): %v", err)
	}
	if !res.Matched {
		t.Errorf("Matched = false, want true; CertPubKey=%s KeyPubKey=%s", res.CertPubKey, res.KeyPubKey)
	}
	if res.KeyPath != "(stdin)" {
		t.Errorf("KeyPath = %q, want %q", res.KeyPath, "(stdin)")
	}
	if res.CertPath != certPEM {
		t.Errorf("CertPath = %q, want %q", res.CertPath, certPEM)
	}
}

func TestMatch(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	leaf, leafKey := makeCert(t, "example.com", false, root, rootKey)
	_, otherKey := makeCert(t, "other.com", false, root, rootKey)

	leafPEM := writePEM(t, []*x509.Certificate{leaf})
	leafKeyPEM := writeKeyPEM(t, leafKey)
	otherKeyPEM := writeKeyPEM(t, otherKey)
	chainPEM := writePEM(t, []*x509.Certificate{leaf, root})

	tests := []struct {
		name        string
		path1       string
		path2       string
		wantMatched bool
		wantErr     bool
	}{
		{
			name:        "cert then key - match",
			path1:       leafPEM,
			path2:       leafKeyPEM,
			wantMatched: true,
		},
		{
			name:        "key then cert - match (order independent)",
			path1:       leafKeyPEM,
			path2:       leafPEM,
			wantMatched: true,
		},
		{
			name:        "cert then wrong key - mismatch",
			path1:       leafPEM,
			path2:       otherKeyPEM,
			wantMatched: false,
		},
		{
			name:        "chain file then key - uses leaf cert",
			path1:       chainPEM,
			path2:       leafKeyPEM,
			wantMatched: true,
		},
		{
			name:    "two cert files - error",
			path1:   leafPEM,
			path2:   chainPEM,
			wantErr: true,
		},
		{
			name:    "two key files - error",
			path1:   leafKeyPEM,
			path2:   otherKeyPEM,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Match(tc.path1, tc.path2)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("Match returned error: %v", err)
			}
			if r.Matched != tc.wantMatched {
				t.Errorf("Matched = %v, want %v; CertPubKey=%s KeyPubKey=%s",
					r.Matched, tc.wantMatched, r.CertPubKey, r.KeyPubKey)
			}
		})
	}
}

func TestGetCertRoleName(t *testing.T) {
	cert := func(selfSigned, isCA bool) *CertDetails {
		return &CertDetails{Cert: &x509.Certificate{IsCA: isCA}, IsSelfSigned: selfSigned}
	}
	leaf := cert(false, false)
	inter := cert(false, true)
	root := cert(true, true)
	v1Inter := cert(false, false) // X.509 v1: no extensions, so no CA flag
	v1Root := cert(true, false)

	tests := []struct {
		name  string
		chain []*CertDetails
		want  []string
	}{
		{"full chain", []*CertDetails{leaf, inter, inter, root}, []string{"Leaf", "Intermediate 1", "Intermediate 2", "Root"}},
		{"no root", []*CertDetails{leaf, inter, inter}, []string{"Leaf", "Intermediate 1", "Intermediate 2"}},
		{"leaf only", []*CertDetails{leaf}, []string{"Leaf"}},
		{"self-signed leaf", []*CertDetails{cert(true, false)}, []string{"Leaf (Self-Signed)"}},
		{"root only", []*CertDetails{root}, []string{"Root"}},
		{"no leaf", []*CertDetails{inter, inter, root}, []string{"Intermediate 1", "Intermediate 2", "Root"}},
		{"v1 CAs", []*CertDetails{leaf, v1Inter, v1Root}, []string{"Leaf", "Intermediate 1", "Root"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for i, want := range tc.want {
				if got := getCertRoleName(i, tc.chain); got != want {
					t.Errorf("position %d = %q, want %q", i, got, want)
				}
			}
		})
	}
}

func TestParseHostPort(t *testing.T) {
	tests := []struct {
		input       string
		defaultPort int
		wantHost    string
		wantPort    int
		wantErr     bool
	}{
		{"example.com", 443, "example.com", 443, false},
		{"example.com:8443", 443, "example.com", 8443, false},
		{"https://example.com", 443, "example.com", 443, false},
		{"https://example.com:8443", 443, "example.com", 8443, false},
		{"https://example.com/some/path", 443, "example.com", 443, false},
		{"http://example.com", 80, "example.com", 80, false},
		{"example.com:abc", 443, "", 0, true},
		{"example.com:0", 443, "", 0, true},
		{"example.com:99999", 443, "", 0, true},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			host, port, err := ParseHostPort(tc.input, tc.defaultPort)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if host != tc.wantHost {
				t.Errorf("host = %q, want %q", host, tc.wantHost)
			}
			if port != tc.wantPort {
				t.Errorf("port = %d, want %d", port, tc.wantPort)
			}
		})
	}
}

// makeSANCert creates a self-signed cert with an empty subject and the given DNS names.
func makeSANCert(t *testing.T, dnsNames []string) *x509.Certificate {
	t.Helper()
	cert, _ := signCert(t, &x509.Certificate{
		SerialNumber: nextSerial(),
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}, nil, nil)
	return cert
}

func TestComputePositions_SANOnly(t *testing.T) {
	a := makeSANCert(t, []string{"example.com"})
	b := makeSANCert(t, []string{"example.com"})
	c := makeSANCert(t, []string{"other.com"})

	details := func(cert *x509.Certificate) []*CertDetails {
		return buildCertDetails([]*x509.Certificate{cert}, []string{""})
	}

	renewed := computePositions(details(b), details(a))
	if renewed[0].Status != StatusRenewed {
		t.Errorf("same SANs, different serial: status = %v, want StatusRenewed", renewed[0].Status)
	}

	different := computePositions(details(c), details(a))
	if different[0].Status != StatusDifferent {
		t.Errorf("different SANs: status = %v, want StatusDifferent", different[0].Status)
	}
}

func TestSANStrings(t *testing.T) {
	u, _ := url.Parse("spiffe://example.org/svc")
	cert := &x509.Certificate{
		DNSNames:       []string{"example.com", "www.example.com"},
		IPAddresses:    []net.IP{net.ParseIP("10.0.0.1")},
		EmailAddresses: []string{"ops@example.com"},
		URIs:           []*url.URL{u},
	}
	want := []string{"DNS:example.com", "DNS:www.example.com", "IP:10.0.0.1", "email:ops@example.com", "URI:spiffe://example.org/svc"}
	if got := sanStrings(cert); !slices.Equal(got, want) {
		t.Errorf("sanStrings = %v, want %v", got, want)
	}
}

func TestFormatSANs_Cap(t *testing.T) {
	var sans []string
	for i := range maxSANsShown + 3 {
		sans = append(sans, fmt.Sprintf("DNS:h%d.example.com", i))
	}
	got := stripANSI(formatSANs(sans))
	if !strings.HasSuffix(got, "(+3 more)") {
		t.Errorf("formatSANs = %q, want suffix (+3 more)", got)
	}
	if strings.Contains(got, fmt.Sprintf("h%d.", maxSANsShown)) {
		t.Errorf("formatSANs = %q, listed a name past the cap", got)
	}
	if got := formatSANs(sans[:2]); got != "DNS:h0.example.com, DNS:h1.example.com" {
		t.Errorf("formatSANs(2) = %q", got)
	}
}

func TestRenderSANs(t *testing.T) {
	withSAN := buildCertDetails([]*x509.Certificate{makeSANCert(t, []string{"a.example.com", "b.example.com"})}, []string{""})
	noSAN := buildCertDetails([]*x509.Certificate{makeSANCert(t, nil)}, []string{""})

	out := stripANSI(renderShowResult(&ShowResult{Path: "x.pem", Certs: withSAN}, 80))
	if !strings.Contains(out, "SANs: DNS:a.example.com, DNS:b.example.com") {
		t.Errorf("show output missing SANs line:\n%s", out)
	}
	if out := stripANSI(renderShowResult(&ShowResult{Path: "x.pem", Certs: noSAN}, 80)); strings.Contains(out, "SANs:") {
		t.Errorf("show output has SANs line for cert without SANs:\n%s", out)
	}

	renewed := buildCertDetails([]*x509.Certificate{makeSANCert(t, []string{"b.example.com", "c.example.com"})}, []string{""})
	panel := stripANSI(renderComparePanel(renewed[0], withSAN[0], "leaf"))
	if !strings.Contains(panel, "Added  : DNS:c.example.com") || !strings.Contains(panel, "Removed: DNS:a.example.com") {
		t.Errorf("compare panel missing SAN changes:\n%s", panel)
	}
}

func TestRenderChainTree_Alignment(t *testing.T) {
	root, rootKey := makeCert(t, "Root", true, nil, nil)
	inter, interKey := makeCert(t, "Inter", true, root, rootKey)
	leaf, _ := makeCert(t, "leaf.example.com", false, inter, interKey)
	ordered := buildCertDetails([]*x509.Certificate{leaf, inter, root}, []string{"", "", ""})

	got := stripANSI(renderChainTree(ordered))
	want := "" +
		"  [Root]     CN=Root\n" +
		"  [Interm 1] └── CN=Inter\n" +
		"  [Leaf]         └── CN=leaf.example.com\n"
	if got != want {
		t.Errorf("renderChainTree =\n%s\nwant\n%s", got, want)
	}
}

func TestMatch_EncryptedKey(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	leaf, _ := makeCert(t, "example.com", false, root, rootKey)
	certPEM := writePEM(t, []*x509.Certificate{leaf})

	f, err := os.CreateTemp(t.TempDir(), "*.key.pem")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	block := &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("not-a-real-key")}
	if err := pem.Encode(f, block); err != nil {
		t.Fatalf("encode pem: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	_, err = Match(certPEM, f.Name())
	if err == nil {
		t.Fatal("expected error for encrypted key, got nil")
	}
	if !strings.Contains(err.Error(), "encrypted") {
		t.Errorf("error should mention encryption, got: %v", err)
	}
}

func TestComplianceIssues(t *testing.T) {
	negSerial := big.NewInt(-1)
	zeroSerial := big.NewInt(0)
	longSerial := new(big.Int).SetBytes(bytes.Repeat([]byte{0xff}, 21))

	tests := []struct {
		name       string
		cert       *x509.Certificate
		wantIssues []string
	}{
		{
			name:       "negative serial",
			cert:       &x509.Certificate{SerialNumber: negSerial},
			wantIssues: []string{"non-positive serial number (RFC 5280 §4.1.2.2)"},
		},
		{
			name:       "zero serial",
			cert:       &x509.Certificate{SerialNumber: zeroSerial},
			wantIssues: []string{"non-positive serial number (RFC 5280 §4.1.2.2)"},
		},
		{
			name:       "serial too long",
			cert:       &x509.Certificate{SerialNumber: longSerial},
			wantIssues: []string{"serial number too long: 21 bytes, max 20 (RFC 5280 §4.1.2.2)"},
		},
		{
			name: "NotAfter before NotBefore",
			cert: &x509.Certificate{
				SerialNumber: big.NewInt(1),
				NotBefore:    time.Now().Add(time.Hour),
				NotAfter:     time.Now(),
			},
			wantIssues: []string{"NotAfter is before NotBefore (RFC 5280 §4.1.2.5)"},
		},
		{
			name: "CA without BasicConstraints",
			cert: &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				IsCA:                  true,
				BasicConstraintsValid: false,
			},
			wantIssues: []string{"CA certificate missing BasicConstraints extension (RFC 5280 §4.2.1.9)"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := complianceIssues(tc.cert)
			for _, want := range tc.wantIssues {
				if !slices.Contains(got, want) {
					t.Errorf("missing issue %q in %v", want, got)
				}
			}
		})
	}
}

func TestReadInput(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "in.pem")
		if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
		data, err := readInput(path)
		if err != nil {
			t.Fatalf("readInput(file): %v", err)
		}
		if string(data) != "hello" {
			t.Errorf("got %q, want %q", data, "hello")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		if _, err := readInput(filepath.Join(t.TempDir(), "nope.pem")); err == nil {
			t.Error("expected error for missing file")
		}
	})

	// Not parallel: swaps os.Stdin.
	t.Run("stdin", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdin
		os.Stdin = r
		t.Cleanup(func() { os.Stdin = old })

		go func() {
			_, _ = w.WriteString("piped")
			_ = w.Close()
		}()

		data, err := readInput("-")
		if err != nil {
			t.Fatalf("readInput(-): %v", err)
		}
		if string(data) != "piped" {
			t.Errorf("got %q, want %q", data, "piped")
		}
	})
}

func TestReorder(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	inter, interKey := makeCert(t, "Intermediate CA", true, root, rootKey)
	leaf, _ := makeCert(t, "Leaf", false, inter, interKey)
	unrelated, _ := makeCert(t, "Unrelated", true, nil, nil)

	tests := []struct {
		name        string
		file        []*x509.Certificate
		wantDropped []string
	}{
		{"already ordered", []*x509.Certificate{leaf, inter, root}, nil},
		{"reversed", []*x509.Certificate{root, inter, leaf}, nil},
		{"shuffled", []*x509.Certificate{inter, root, leaf}, nil},
		{"unrelated cert", []*x509.Certificate{unrelated, root, leaf, inter}, []string{"Unrelated"}},
		{"duplicate", []*x509.Certificate{inter, leaf, inter, root}, []string{"Intermediate CA"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := Reorder(writePEM(t, tt.file))
			if err != nil {
				t.Fatalf("Reorder: %v", err)
			}
			var dropped []string
			for _, c := range r.Dropped {
				dropped = append(dropped, c.SubjectCN)
			}
			if !slices.Equal(dropped, tt.wantDropped) {
				t.Errorf("dropped = %v, want %v", dropped, tt.wantDropped)
			}

			// The output must parse back as a correctly ordered, passing chain.
			out := filepath.Join(t.TempDir(), "out.pem")
			if err := os.WriteFile(out, r.PEM(), 0o600); err != nil {
				t.Fatalf("write output: %v", err)
			}
			v, err := Validate(t.Context(), out, ValidateOptions{RequireRoot: true})
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if !v.Passed {
				t.Errorf("reordered chain failed validation: %v", v.FailReasons)
			}
			var got []string
			for _, c := range v.ParsedCerts {
				got = append(got, c.SubjectCN)
			}
			want := []string{"Leaf", "Intermediate CA", "Root CA"}
			if !slices.Equal(got, want) {
				t.Errorf("output order = %v, want %v", got, want)
			}
		})
	}
}

func TestCheckCompleteness(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	inter, interKey := makeCert(t, "Intermediate CA", true, root, rootKey)
	stranger, _ := makeCert(t, "Stranger", true, nil, nil)

	var fetches atomic.Int64
	mux := http.NewServeMux()
	serve := func(path string, body []byte) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	}
	serve("/root.crt", root.Raw)
	serve("/inter.crt", inter.Raw)
	serve("/inter.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.Raw}))
	serve("/stranger.crt", stranger.Raw)
	serve("/junk", []byte("not a cert"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	// leaf signs a leaf under parent whose AIA points at the given paths.
	leaf := func(parent *x509.Certificate, parentKey *ecdsa.PrivateKey, paths ...string) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: nextSerial(),
			Subject:      pkix.Name{CommonName: "Leaf"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
		}
		for _, p := range paths {
			tmpl.IssuingCertificateURL = append(tmpl.IssuingCertificateURL, srv.URL+p)
		}
		c, _ := signCert(t, tmpl, parent, parentKey)
		return c
	}
	underInter := func(paths ...string) *x509.Certificate { return leaf(inter, interKey, paths...) }

	tests := []struct {
		name      string
		chain     []*x509.Certificate
		offline   bool
		want      CompletenessStatus
		wantStr   string // expected Root, Missing or Reason substring
		wantFetch bool
	}{
		{"ends at root", []*x509.Certificate{underInter(), inter, root}, false, ChainComplete, "", false},
		{"intermediates present", []*x509.Certificate{underInter("/root.crt"), inter}, false, ChainComplete, "", false},
		{"self-signed leaf", []*x509.Certificate{root}, false, ChainComplete, "", false},
		{"leaf under root", []*x509.Certificate{leaf(root, rootKey, "/root.crt")}, false, ChainComplete, "Root CA", true},
		{"intermediate missing", []*x509.Certificate{underInter("/inter.crt")}, false, ChainIncomplete, "Intermediate CA", true},
		{"intermediate missing, PEM", []*x509.Certificate{underInter("/inter.pem")}, false, ChainIncomplete, "Intermediate CA", true},
		{"falls through to next URL", []*x509.Certificate{underInter("/missing", "/inter.crt")}, false, ChainIncomplete, "Intermediate CA", true},
		{"no AIA", []*x509.Certificate{underInter()}, false, ChainUnknown, "no AIA", false},
		{"offline", []*x509.Certificate{underInter("/inter.crt")}, true, ChainUnknown, "offline", false},
		{"404", []*x509.Certificate{underInter("/missing")}, false, ChainUnknown, "404", true},
		{"not a cert", []*x509.Certificate{underInter("/junk")}, false, ChainUnknown, "not a DER or PEM", true},
		{"wrong issuer", []*x509.Certificate{underInter("/stranger.crt")}, false, ChainUnknown, "did not sign", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fetches.Store(0)
			parsed := buildCertDetails(tt.chain, make([]string, len(tt.chain)))
			got := checkCompleteness(t.Context(), orderChainDetails(parsed), tt.offline)
			if got.Status != tt.want {
				t.Fatalf("Status = %v, want %v (%+v)", got.Status, tt.want, got)
			}
			if s := got.Root + got.Missing + got.Reason; !strings.Contains(s, tt.wantStr) {
				t.Errorf("got %+v, want it to mention %q", got, tt.wantStr)
			}
			if (fetches.Load() > 0) != tt.wantFetch {
				t.Errorf("fetched %d times, want fetch=%v", fetches.Load(), tt.wantFetch)
			}
		})
	}
}

// TestValidate_Completeness covers the Validate wiring and rendering of the
// AIA check; checkCompleteness itself is covered by TestCheckCompleteness.
func TestValidate_Completeness(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	inter, interKey := makeCert(t, "Intermediate CA", true, root, rootKey)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(inter.Raw)
	}))
	t.Cleanup(srv.Close)

	leaf, _ := signCert(t, &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: "Leaf"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{srv.URL + "/inter.crt"},
	}, inter, interKey)
	path := writePEM(t, []*x509.Certificate{leaf})

	tests := []struct {
		name       string
		opts       ValidateOptions
		wantPassed bool
		wantOut    []string
	}{
		{"online", ValidateOptions{}, false, []string{
			"FAIL", "missing intermediate Intermediate CA", "Fetch:  " + srv.URL + "/inter.crt",
			"an intermediate certificate is missing from the file",
		}},
		{"offline", ValidateOptions{Offline: true}, true, []string{
			"UNKNOWN", "only the leaf was sent", "(offline)",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Validate(t.Context(), path, tc.opts)
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if r.Passed != tc.wantPassed {
				t.Errorf("Passed = %v, want %v; FailReasons = %v", r.Passed, tc.wantPassed, r.FailReasons)
			}
			out := stripANSI(renderValidationResult(r, 80))
			for _, w := range tc.wantOut {
				if !strings.Contains(out, w) {
					t.Errorf("output missing %q", w)
				}
			}
		})
	}
}

func TestFetchIssuer_RejectsScheme(t *testing.T) {
	if _, err := fetchIssuer(t.Context(), "ldap://ca.test/cn=issuer"); err == nil {
		t.Error("expected error for ldap URL")
	}
}

func TestRenderShortValidationResult(t *testing.T) {
	root, rootKey := makeCert(t, "Root CA", true, nil, nil)
	leaf, _ := makeCert(t, "example.com", false, root, rootKey)

	tests := []struct {
		name  string
		certs []*x509.Certificate
		want  []string
	}{
		{
			name:  "valid chain",
			certs: []*x509.Certificate{leaf, root},
			want:  []string{"PASS", "Leaf", "example.com", "Root", "signatures ✓", "completeness ✓", "order ✓"},
		},
		{
			name:  "wrong order",
			certs: []*x509.Certificate{root, leaf},
			want:  []string{"FAIL", "order ✗", "Reasons: the physical order"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Validate(t.Context(), writePEM(t, tc.certs), ValidateOptions{})
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			out := stripANSI(renderShortValidationResult(r))
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output missing %q:\n%s", w, out)
				}
			}
			if fp := r.Ordered[0].Fingerprint[:shortFingerprintLen]; !strings.Contains(out, fp) {
				t.Errorf("output missing leaf fingerprint %q", fp)
			}
		})
	}
}
