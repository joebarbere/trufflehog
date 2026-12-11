package terraformcloudpersonaltoken

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
)

func fakeClient(fn func(*http.Request) (*http.Response, error)) *http.Client {
	return &http.Client{Transport: common.FakeTransport{CreateResponse: fn}}
}

func fakeResponse(req *http.Request, status int) *http.Response {
	return &http.Response{Request: req, StatusCode: status, Body: io.NopCloser(strings.NewReader("{}"))}
}

func statusClient(status int) *http.Client {
	return fakeClient(func(req *http.Request) (*http.Response, error) {
		return fakeResponse(req, status), nil
	})
}

func TestTerraformCloudPersonalToken_Verification(t *testing.T) {
	tests := []struct {
		name         string
		client       *http.Client
		wantVerified bool
		wantErr      string // substring of the verification error; empty for none
	}{
		{name: "accepted", client: statusClient(http.StatusOK), wantVerified: true},
		{name: "rejected", client: statusClient(http.StatusUnauthorized)},
		{name: "not a user token or not permitted", client: statusClient(http.StatusNotFound),
			wantErr: "unexpected HTTP response status 404"},
		{name: "server error", client: statusClient(http.StatusServiceUnavailable),
			wantErr: "unexpected HTTP response status 503"},
		{name: "unreachable", client: fakeClient(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial tcp: i/o timeout")
		}), wantErr: "i/o timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, err := Scanner{client: tt.client}.FromData(context.Background(), true,
				[]byte("token = \""+validPattern+"\""))
			if err != nil {
				t.Fatalf("FromData: %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("got %d results, want 1", len(results))
			}
			r := results[0]
			if r.Verified != tt.wantVerified {
				t.Errorf("Verified = %v, want %v", r.Verified, tt.wantVerified)
			}
			gotErr := r.VerificationError()
			switch {
			case tt.wantErr == "" && gotErr != nil:
				t.Errorf("unexpected verification error: %v", gotErr)
			case tt.wantErr != "" && (gotErr == nil || !strings.Contains(gotErr.Error(), tt.wantErr)):
				t.Errorf("verification error = %v, want one containing %q", gotErr, tt.wantErr)
			}
		})
	}
}

func TestTerraformCloudPersonalToken_VerificationRequest(t *testing.T) {
	var got *http.Request
	client := fakeClient(func(req *http.Request) (*http.Response, error) {
		got = req
		return fakeResponse(req, http.StatusOK), nil
	})
	if _, err := (Scanner{client: client}).FromData(context.Background(), true, []byte(validPattern)); err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("no verification request was made")
	}
	if got.URL.String() != "https://app.terraform.io/api/v2/account/details" {
		t.Errorf("URL = %s", got.URL)
	}
	if got.Header.Get("Authorization") != "Bearer "+validPattern {
		t.Errorf("Authorization header not set to the token")
	}
}

func TestTerraformCloudPersonalToken_NoVerification(t *testing.T) {
	client := fakeClient(func(*http.Request) (*http.Response, error) {
		t.Fatal("verification request made with verify=false")
		return nil, nil
	})
	results, err := Scanner{client: client}.FromData(context.Background(), false, []byte(validPattern))
	if err != nil || len(results) != 1 || results[0].Verified || results[0].VerificationError() != nil {
		t.Fatalf("results = %+v, err = %v", results, err)
	}
}
