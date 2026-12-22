package envelope

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

func TestSealedBoxRoundTripAndAuthFailures(t *testing.T) {
	priv, pubB64, err := GenerateSealingKeypair()
	if err != nil {
		t.Fatalf("GenerateSealingKeypair: %v", err)
	}
	encodedPriv := EncodeSealingPrivateKey(priv)
	decodedPriv, err := DecodeSealingPrivateKey(encodedPriv)
	if err != nil {
		t.Fatalf("DecodeSealingPrivateKey: %v", err)
	}

	secret := []byte(`{"provider":"gitlab","token":"glpat-test-secret-value"}`)
	box, err := SealToPublicKey(pubB64, "git_account:agt_1", secret)
	if err != nil {
		t.Fatalf("SealToPublicKey: %v", err)
	}
	plain, err := OpenSealedBox(decodedPriv, "git_account:agt_1", box)
	if err != nil {
		t.Fatalf("OpenSealedBox: %v", err)
	}
	if !bytes.Equal(plain, secret) {
		t.Fatalf("round-trip mismatch: got %q, want %q", plain, secret)
	}

	// Wrong domain must fail authentication.
	if _, err := OpenSealedBox(decodedPriv, "git_account:agt_2", box); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on wrong domain, got %v", err)
	}

	// Wrong recipient private key must fail.
	otherPriv, _, err := GenerateSealingKeypair()
	if err != nil {
		t.Fatalf("GenerateSealingKeypair other: %v", err)
	}
	if _, err := OpenSealedBox(otherPriv, "git_account:agt_1", box); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on wrong key, got %v", err)
	}

	// Tampered ciphertext must fail.
	ctBytes, _ := base64.StdEncoding.DecodeString(box.Ciphertext)
	ctBytes[0] ^= 0xff
	badBox := box
	badBox.Ciphertext = base64.StdEncoding.EncodeToString(ctBytes)
	if _, err := OpenSealedBox(decodedPriv, "git_account:agt_1", badBox); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on tampered ciphertext, got %v", err)
	}

	// Empty or oversized plaintext rejected.
	if _, err := SealToPublicKey(pubB64, "d", nil); err == nil {
		t.Fatal("expected error for empty plaintext")
	}
	oversized := make([]byte, MaxSealedPlaintextBytes+1)
	if _, err := SealToPublicKey(pubB64, "d", oversized); err == nil {
		t.Fatal("expected error for oversized plaintext")
	}
}
