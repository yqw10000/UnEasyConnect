package atrust

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func captchaPNG(t *testing.T, width int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewGray(image.Rect(0, 0, width, 80))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestClickCaptchaValidation(t *testing.T) {
	data := captchaPNG(t, 120)
	c := new(Client)
	for _, raw := range []string{"", "[]", "[[0]]", "[[0,1,2]]", "[[null,1]]", "[[-1,0]]", "[[120,0]]", "[[0,80]]"} {
		c.opts.ChallengeHandler = func(context.Context, easyconnect.Challenge) (string, error) { return raw, nil }
		if _, err := c.clickCaptcha(t.Context(), data); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	c.opts.ChallengeHandler = func(context.Context, easyconnect.Challenge) (string, error) {
		t.Fatal("unexpected prompt")
		return "", nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.clickCaptcha(ctx, data); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := c.clickCaptcha(t.Context(), nil); err == nil {
		t.Fatal("accepted missing image")
	}
	c.opts.NonInteractive = true
	if _, err := c.clickCaptcha(t.Context(), data); err == nil {
		t.Fatal("accepted non-interactive login")
	}
}

func TestLoginClickCaptchaRetry(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fetches, posts := 0, 0
	images := [][]byte{captchaPNG(t, 100), captchaPNG(t, 120), captchaPNG(t, 160)}
	attempt := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","authServerInfoList":[{"authType":"auth/psw","loginDomain":"test"}]}}`, key.N)
		case "/passport/v1/public/checkCode":
			w.Write(images[fetches])
			fetches++
		case "/passport/v1/auth/psw":
			posts++
			var body struct{ GraphCheckCode string }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if body.GraphCheckCode != "" {
				want := fmt.Sprintf(`{"coordinates":[[%d,20],[30,40]],"width":%d,"height":80}`, attempt, 120+40*attempt)
				if body.GraphCheckCode != want {
					t.Errorf("got %q, want %q", body.GraphCheckCode, want)
				}
				attempt++
			}
			if attempt < 2 {
				fmt.Fprint(w, `{"code":1,"data":{"graphCheckCodeEnable":1}}`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "verified", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"ticket"}}`)
		case "/controller/v1/public/reportEnv", "/passport/v1/auth/authCheck":
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/user/logout":
			fmt.Fprint(w, `{"code":0}`)
			return
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	prompts := 0
	c, err := New(easyconnect.Options{Server: server.URL, Dialer: &net.Dialer{}, RootCAs: pool, Timeout: time.Second, ChallengeHandler: func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
		if ch.Kind != "click-captcha" || prompts >= len(images) || !bytes.Equal(ch.Image, images[prompts]) {
			return "", errors.New("unexpected captcha")
		}
		prompts++
		if prompts == 1 {
			return "", easyconnect.ErrRefreshCaptcha
		}
		return fmt.Sprintf("[[%d,20],[30,40]]", prompts-2), nil
	}}, "test", "00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.opts.NonInteractive = true
	c.AllowWebCaptcha = true
	if err := c.Login(t.Context(), "demo", "password"); err != nil {
		t.Fatal(err)
	}
	if prompts != 3 || posts != 3 || c.login.SID != "verified" {
		t.Fatal("retry did not complete login")
	}
}

func TestLoginTextCaptcha(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, login, mode string
		width             int
		prompts           []string
	}{
		{"auto text", "password", "", 240, []string{"captcha"}},
		{"switch and refresh", "password", "auto", 120, []string{"click-captcha", "captcha", "captcha"}},
		{"switch twice", "password", "text", 120, []string{"captcha", "click-captcha", "captcha"}},
		{"sms", "sms", "click", 320, []string{"click-captcha", "captcha", "sms"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := captchaPNG(t, tc.width)
			kind := "auth/psw"
			if tc.login == "sms" {
				kind = "auth/smsCheckCode"
			}
			posts, fetches, prompts := 0, 0, 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","authServerInfoList":[{"authType":%q,"loginDomain":"test"}]}}`, key.N, kind)
				case "/passport/v1/public/checkCode":
					fetches++
					w.Write(data)
				case "/passport/v1/auth/psw", "/passport/v1/public/sendSms":
					posts++
					var body struct{ GraphCheckCode string }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if posts == 1 {
						if body.GraphCheckCode != "" {
							t.Error("unexpected first answer")
						}
						fmt.Fprint(w, `{"code":1,"data":{"graphCheckCodeEnable":1}}`)
						return
					}
					if body.GraphCheckCode != "aB03" {
						t.Error("incorrect captcha payload")
					}
					if tc.login == "sms" {
						fmt.Fprint(w, `{"code":0}`)
						return
					}
					fallthrough
				case "/passport/v1/auth/smsCheckCode":
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "verified", Path: "/"})
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/user/onlineInfo":
					fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
				case "/passport/v1/user/logout":
					fmt.Fprint(w, `{"code":0}`)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			pool := x509.NewCertPool()
			pool.AddCert(server.Certificate())
			c, err := New(easyconnect.Options{Server: server.URL, Dialer: &net.Dialer{}, RootCAs: pool, Timeout: time.Second, ChallengeHandler: func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
				if prompts >= len(tc.prompts) || ch.Kind != tc.prompts[prompts] {
					t.Fatalf("unexpected prompt %d: %s", prompts, ch.Kind)
				}
				prompts++
				if ch.Kind == "sms" {
					return "123456", nil
				}
				if !ch.CanSwitchCaptcha || !bytes.Equal(data, ch.Image) {
					t.Fatal("not switchable or wrong image")
				}
				if tc.name == "switch and refresh" && prompts == 2 {
					return "", easyconnect.ErrRefreshCaptcha
				}
				if ch.Kind == "click-captcha" || tc.name == "switch twice" && prompts == 1 {
					return "", easyconnect.ErrSwitchCaptcha
				}
				return "aB03", nil
			}}, "test", "00112233445566778899aabbccddeeff")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetLoginMethod(tc.login)
			c.SetCaptchaType(tc.mode)
			if tc.name == "switch and refresh" {
				c.opts.NonInteractive = true
				c.AllowWebCaptcha = true
			}
			if err := c.Login(t.Context(), "13812345678", "password"); err != nil {
				t.Fatal(err)
			}
			want := 1
			if tc.name == "switch and refresh" {
				want++
			}
			if fetches != want || posts != 2 || prompts != len(tc.prompts) {
				t.Fatal(fetches, posts, prompts)
			}
		})
	}
}
