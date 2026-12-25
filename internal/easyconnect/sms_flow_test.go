package easyconnect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoginSMSResendFlow(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"existing code", "resend", "rejected", "rate limited", "cancel after resend"} {
		t.Run(scenario, func(t *testing.T) {
			// Both a successful resend and a refused one must still require
			// an explicit code submission and any subsequent MFA challenge.
			want := []string{"login_auth", "login_psw", "login_sms"}
			if scenario != "existing code" {
				want = append(want, "post_sms")
			}
			if scenario != "cancel after resend" {
				want = append(want, "login_sms1", "login_token")
			}
			var requests atomic.Int32
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				i := int(requests.Add(1)) - 1
				if i >= len(want) || r.URL.Path != "/por/"+want[i]+".csp" {
					t.Errorf("unexpected request #%d: %s", i+1, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				if i > 0 && r.Method != http.MethodPost {
					t.Errorf("expected POST for %s", want[i])
				}
				switch want[i] {
				case "login_auth":
					fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
				case "login_psw":
					fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/sms</NextService><TwfID>sms</TwfID></Auth>")
				case "login_sms":
					fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><USER_PHONE>****1234</USER_PHONE><SmsSendInterval>0</SmsSendInterval><IS_IN_PERIOD>1</IS_IN_PERIOD></Auth>")
				case "post_sms":
					if r.Header.Get("Cookie") != "TWFID=sms" || r.URL.RawQuery != "apiversion=1" ||
						r.ParseForm() != nil || r.PostForm.Encode() != "phone_index=0&phone_number=" {
						t.Error("resend must use the current session and the bound phone only")
					}
					switch scenario {
					case "rate limited":
						w.Header().Set("Retry-After", "120")
						http.Error(w, "private-value", http.StatusTooManyRequests)
					case "rejected":
						fmt.Fprint(w, "<Auth><ErrorCode>20212</ErrorCode><Message>private-value</Message></Auth>")
					default:
						fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><TwfID>rotated</TwfID><SmsSendInterval>90</SmsSendInterval></Auth>")
					}
				case "login_sms1":
					session := "sms"
					if scenario == "resend" {
						session = "rotated"
					}
					if r.Header.Get("Cookie") != "TWFID="+session || r.PostFormValue("svpn_inputsms") != "001234" {
						t.Error("incorrect SMS session or code")
					}
					fmt.Fprint(w, "<Auth><Message>Auth sms suc</Message><TwfID>token</TwfID><NextAuth>7</NextAuth></Auth>")
				case "login_token":
					if r.Header.Get("Cookie") != "TWFID=token" || r.PostFormValue("svpn_inputtoken") != "654321" {
						t.Error("incorrect follow-up MFA session or code")
					}
					fmt.Fprint(w, "<Auth><Message>Totp auth succ</Message><TwfID>authenticated</TwfID></Auth>")
				}
			}))
			defer gateway.Close()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			prompt := func(_ context.Context, ch Challenge) (string, error) {
				if ch.Kind == "totp" {
					if ch.ResendSMS != nil {
						t.Error("resend available outside SMS step")
					}
					return "654321", nil
				}
				if ch.Kind != "sms" || ch.Recipient != "****1234" || ch.ResendSMS == nil || requests.Load() != 3 {
					t.Fatal("expected a single SMS prompt before any resend")
				}
				if scenario != "existing code" {
					started := time.Now()
					status, err := ch.ResendSMS()
					if err != nil || status.Message == "" || strings.Contains(status.Message, "private-value") {
						t.Fatalf("expected safe, nonterminal resend result: %+v %v", status, err)
					}
					wait := 90 * time.Second // SmsSendInterval
					switch scenario {
					case "rate limited":
						wait = 120 * time.Second // Retry-After
					case "rejected":
						wait = time.Minute // No interval provided.
					}
					if status.Disabled || status.RetryAt.Before(started.Add(wait)) || status.RetryAt.After(time.Now().Add(wait)) {
						t.Errorf("expected %s resend cooldown, got %+v", wait, status)
					}
					if scenario == "cancel after resend" {
						cancel()
						return "", ctx.Err()
					}
				}
				return "001234", nil
			}
			c, err := New(Options{Server: gateway.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true, ChallengeHandler: prompt})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = c.Login(ctx, "demo", "mock-password")
			if scenario == "cancel after resend" {
				if !errors.Is(err, context.Canceled) || c.session != "" {
					t.Fatalf("cancellation did not clear the session: %v", err)
				}
			} else if err != nil || c.session != "authenticated" {
				t.Fatalf("login did not complete the MFA chain: %v", err)
			}
			if int(requests.Load()) != len(want) {
				t.Fatalf("got %d requests, expected %v", requests.Load(), want)
			}
		})
	}
}
