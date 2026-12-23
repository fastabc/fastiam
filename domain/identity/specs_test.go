package identity

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestClientSpecRealmIsTrustedInput(t *testing.T) {
	b, err := json.Marshal(ClientSpec{RealmID: "fixture_realm", Name: "fixture client"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("fixture_realm")) || bytes.Contains(b, []byte("realm_id")) {
		t.Fatal("client specification exported its trusted realm in HTTP JSON")
	}

	dec := json.NewDecoder(strings.NewReader(`{"name":"fixture client","realm_id":"fixture_realm"}`))
	dec.DisallowUnknownFields()
	var in ClientSpec
	if err := dec.Decode(&in); err == nil || in.RealmID != "" {
		t.Fatal("strict JSON decoder accepted a trusted realm assignment")
	}
}

func TestLoginInputDoesNotMarshalCredentials(t *testing.T) {
	b, err := json.Marshal(LoginInput{Identifier: "fixture-account", Password: "fixture-password", TOTPCode: "fixture-otp"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("fixture-password")) || bytes.Contains(b, []byte("fixture-otp")) || !bytes.Contains(b, []byte("fixture-account")) {
		t.Fatal("host login payload serialization must not expose its credentials")
	}
}
