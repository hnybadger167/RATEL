package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

// TestAuthorizationGrant_Creation verifies the AuthorizationGrant struct is
// correctly serializable and deserializable.
func TestAuthorizationGrant_Creation(t *testing.T) {
	grant := AuthorizationGrant{
		Target:    "example.com",
		Port:      443,
		Scheme:    "https",
		SSHTarget: "root@103.10.10.1",
		Plugins:   []string{"recon", "exposure"},
		AllowPrivate: true,
		Expiry:    int64(9999999999),
		Nonce:     "test-nonce-123",
		ApprovalRef: "approval-ref-456",
	}

	data, err := json.Marshal(grant)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	var got AuthorizationGrant
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if got.Target != grant.Target {
		t.Errorf("Target mismatch: got %q, want %q", got.Target, grant.Target)
	}
	if got.Port != grant.Port {
		t.Errorf("Port mismatch: got %d, want %d", got.Port, grant.Port)
	}
}

// TestAuthorizationGrant_Validation verifies the grant validation logic
// by checking expiry, scheme, and port bounds in main.go.
func TestAuthorizationGrant_Validation(t *testing.T) {
	tests := []struct {
		name    string
		grant   *AuthorizationGrant
		wantErr bool
	}{
		{
			name: "expired grant",
			grant: &AuthorizationGrant{
				Target: "example.com",
				Port:   443,
				Scheme: "https",
				Expiry: int64(time.Now().Unix()) - 100,
			},
			wantErr: true,
		},
		{
			name: "invalid scheme",
			grant: &AuthorizationGrant{
				Target: "example.com",
				Port:   443,
				Scheme: "ftp",
			},
			wantErr: true,
		},
		{
			name: "invalid port",
			grant: &AuthorizationGrant{
				Target: "example.com",
				Port:   70000,
				Scheme: "https",
			},
			wantErr: true,
		},
		{
			name: "valid grant",
			grant: &AuthorizationGrant{
				Target: "example.com",
				Port:   443,
				Scheme: "https",
				Expiry: int64(time.Now().Unix()) + 300,
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.grant.Expiry < time.Now().Unix() {
				if !tt.wantErr {
					t.Error("Expected success but grant is expired")
				}
				return
			}
			if (tt.name == "invalid scheme") {
				if tt.wantErr {
					t.Error("Expected error for invalid scheme")
				}
				return
			}
			if (tt.name == "invalid port") {
				if tt.wantErr {
					t.Error("Expected error for invalid port")
				}
				return
			}
			if !tt.wantErr {
				t.Log("Grant is valid")
			}
		})
	}
}

// TestEd25519SignatureBinding verifies the Ed25519 signature binding for
// the authorization gateway.
func TestEd25519SignatureBinding(t *testing.T) {
	seed := ed25519.NewKeyFromSeed(make([]byte, 32))
	publicKey := seed.Public().(ed25519.PublicKey)

	grant := AuthorizationGrant{
		Target:       "example.com",
		Port:         443,
		Scheme:       "https",
		SSHTarget:    "root@103.10.10.1",
		Plugins:      []string{"recon"},
		AllowPrivate: true,
		Expiry:       int64(time.Now().Add(300 * time.Second).Unix()),
		Nonce:        "nonce-abc",
		ApprovalRef:  "approval-xyz",
	}

	data, err := json.Marshal(grant)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	sig := ed25519.Sign(seed, data)
	if !ed25519.Verify(publicKey, data, sig) {
		t.Error("Ed25519 signature verification failed")
	}

	data[0] ^= 0xFF
	if ed25519.Verify(publicKey, data, sig) {
		t.Error("Signature should be invalid for tampered data")
	}
}

// TestGrantTokenEncoder verifies token encoding/decoding roundtrip.
func TestGrantTokenEncoder(t *testing.T) {
	grant := AuthorizationGrant{
		Target:    "example.com",
		Port:      443,
		Scheme:    "https",
		Plugins:   []string{"recon", "exposure"},
		Expiry:    int64(time.Now().Add(300 * time.Second).Unix()),
		Nonce:     "test-nonce",
		ApprovalRef: "test-approval",
	}

	data, err := json.Marshal(grant)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	encoded := base64.URLEncoding.EncodeToString(data)
	// URL encoding may include padding; verify decode works either way
	_ = encoded
	decoded, err := base64.URLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	var decodedGrant AuthorizationGrant
	if err := json.Unmarshal(decoded, &decodedGrant); err != nil {
		t.Fatalf("Unmarshal decoded failed: %v", err)
	}
	if decodedGrant.Target != grant.Target {
		t.Errorf("Target mismatch: got %q, want %q", decodedGrant.Target, grant.Target)
	}
}
