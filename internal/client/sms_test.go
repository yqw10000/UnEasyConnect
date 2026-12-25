package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func smsInputs(inputs ...string) func() (string, error) {
	return func() (string, error) {
		if len(inputs) == 0 {
			return "", io.EOF
		}
		v := inputs[0]
		inputs = inputs[1:]
		return v, nil
	}
}

func TestPromptSMS(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    easyconnect.SMSResendStatus
		inputs    []string
		wantCalls int
		wantText  string
	}{
		{"existing code", easyconnect.SMSResendStatus{}, []string{"001234"}, 0, "/resend"},
		{"resend once", easyconnect.SMSResendStatus{}, []string{" /resend ", "/resend", "001234"}, 1, "秒后可输入 /resend"},
		{"initial wait", easyconnect.SMSResendStatus{RetryAt: time.Now().Add(time.Minute)}, []string{"/resend", "001234"}, 0, "秒后可输入 /resend"},
		{"disabled", easyconnect.SMSResendStatus{Disabled: true}, []string{"/resend", "001234"}, 0, "无法重新发送"},
		{"unsupported", easyconnect.SMSResendStatus{}, []string{"/resend", "001234"}, 0, "无法重新发送"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out strings.Builder
			calls := 0
			ch := easyconnect.Challenge{Kind: "sms", SMSStatus: tc.status}
			if tc.name != "unsupported" {
				ch.ResendSMS = func() (easyconnect.SMSResendStatus, error) {
					calls++
					return easyconnect.SMSResendStatus{Message: "已请求发送", RetryAt: time.Now().Add(time.Minute)}, nil
				}
			}
			answer, err := promptSMS(ch, &out, smsInputs(tc.inputs...))
			if err != nil || answer != "001234" || calls != tc.wantCalls {
				t.Fatalf("incorrect SMS flow: calls=%d, err=%v", calls, err)
			}
			if !strings.Contains(out.String(), tc.wantText) || strings.Count(out.String(), "已请求发送") != calls || strings.Contains(out.String(), answer) {
				t.Fatal("unexpected SMS prompt or exposed verification code")
			}
		})
	}
}

func TestPromptSMSStop(t *testing.T) {
	for _, readErr := range []error{context.Canceled, nil} {
		ch := easyconnect.Challenge{Kind: "sms", ResendSMS: func() (easyconnect.SMSResendStatus, error) {
			if readErr != nil {
				t.Fatal("resend after cancelled read")
			}
			return easyconnect.SMSResendStatus{}, easyconnect.ErrSessionExpired
		}}
		answer, err := promptSMS(ch, io.Discard, func() (string, error) { return "/resend", readErr })
		want := readErr
		if want == nil {
			want = easyconnect.ErrSessionExpired
		}
		if !errors.Is(err, want) || answer != "" {
			t.Fatalf("prompt did not stop on %v: %v", want, err)
		}
	}
}

func TestEasyConnectSMSWithoutTerminal(t *testing.T) {
	orig := isInteractiveTerminal
	isInteractiveTerminal = func() bool { return false }
	defer func() { isInteractiveTerminal = orig }()

	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var config, resend, verify atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, "<Auth><TwfID>test</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
		case "/por/login_psw.csp":
			fmt.Fprint(w, "<Auth><Result>2</Result><ErrorCode>1</ErrorCode><NextAuth>2</NextAuth></Auth>")
		case "/por/login_sms.csp":
			config.Add(1)
			fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><USER_PHONE>****4567</USER_PHONE><IS_IN_PERIOD>1</IS_IN_PERIOD><SmsSendInterval>0</SmsSendInterval></Auth>")
		case "/por/post_sms.csp":
			resend.Add(1)
			fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode></Auth>")
		case "/por/login_sms1.csp":
			verify.Add(1)
			if r.PostFormValue("svpn_inputsms") != "001234" {
				t.Error("unexpected code submitted")
			}
			fmt.Fprint(w, "<Auth><Message>Auth sms suc</Message></Auth>")
		default:
			t.Error("unexpected endpoint", r.URL.Path)
		}
	}))
	defer srv.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: easyconnect, server: '%s', username: demo, password: test}\nconnection: {tls: {verify: false}}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n", srv.URL))
	err = Run(t.Context(), []string{"debug", "login", "-config", path}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "交互式终端") || retrySession(err) ||
		config.Load() != 0 || resend.Load() != 0 || verify.Load() != 0 {
		t.Fatalf("headless login must stop before requesting SMS configuration: %v", err)
	}

	// A desktop handler can still present the SMS challenge without a TTY.
	cfg, err := loadCommandConfig(path, "login", "", false)
	if err != nil {
		t.Fatal(err)
	}
	manager := Manager{ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
		if ch.Kind != "sms" || ch.ResendSMS == nil || resend.Load() != 0 {
			t.Fatal("expected SMS challenge before resend")
		}
		return promptSMS(ch, io.Discard, smsInputs("/resend", "001234"))
	})}
	cfg.session, err = manager.acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.session.release()
	err = runConfigured(t.Context(), &cfg, path, io.Discard, false, func() {})
	if err != nil || config.Load() != 1 || resend.Load() != 1 || verify.Load() != 1 {
		t.Fatalf("interactive login expected one of each SMS request: %v", err)
	}
}
