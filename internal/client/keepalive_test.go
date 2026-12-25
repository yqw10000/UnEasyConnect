package client

import (
	"testing"
	"time"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/topsec"
)

func TestKeepaliveTimerByProtocol(t *testing.T) {
	for _, tc := range []struct {
		name    string
		client  vpnClient
		enabled bool
	}{
		{"EasyConnect", &easyconnect.Client{}, false},
		{"aTrust", &atrust.Client{}, true},
		{"TopSAP", &topsecCLI{Client: &topsec.Client{}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timer := newKeepaliveTimer(tc.client)
			defer timer.stop()
			if (timer.ticks != nil) != tc.enabled || (timer.request != nil) != tc.enabled || (timer.cancel != nil) != tc.enabled {
				t.Fatalf("ticks=%t request=%t cancel=%t, want all %t", timer.ticks != nil, timer.request != nil, timer.cancel != nil, tc.enabled)
			}
		})
	}
}

func TestResumeCheck(t *testing.T) {
	start := time.Now()
	state := resumeState{lastCheck: start, lastPoll: start}
	for _, tc := range []struct {
		sec                 int
		locked, known, want bool
	}{
		{2, true, true, false}, {4, false, false, false}, {6, false, true, true},
		{8, false, true, false}, {22, false, true, true}, {24, false, true, false},
		{26, true, true, false}, {48, true, true, false}, {50, false, true, true},
	} {
		if state.due(start.Add(time.Duration(tc.sec)*time.Second), tc.locked, tc.known) != tc.want {
			t.Fatal(tc)
		}
	}
	if macSessionState != nil {
		_, known := macSessionState()
		t.Log("macOS graphical session available:", known)
	}
}
