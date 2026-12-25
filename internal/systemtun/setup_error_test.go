package systemtun

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWindowsSetupError(t *testing.T) {
	for _, tc := range []struct {
		stage, operation string
		cause            error
		reason, hint     string
	}{
		{"address", "设置虚拟 IP 192.0.2.1", errors.New("netsh: exit status 1: 对象已存在。"), "already_exists", "其他网卡"},
		{"route", "添加路由 198.51.100.0/24", errors.New("The object already exists."), "already_exists", "相同路由"},
		{"dns", "配置系统 DNS", errors.New("Access is denied."), "access_denied", "管理员权限"},
		{"adapter", "创建 Wintun 虚拟网卡", context.DeadlineExceeded, "timeout", "操作超时"},
		{"wintun", "加载 Wintun", errors.New("unknown failure"), "other", "unknown failure"},
	} {
		err := windowsSetupError(tc.stage, tc.operation, tc.cause)
		if !errors.Is(err, tc.cause) || !strings.Contains(err.Error(), tc.operation+"失败") || !strings.Contains(err.Error(), tc.hint) || !strings.Contains(err.Error(), tc.cause.Error()) {
			t.Errorf("unexpected message: %v", err)
		}
		if got := SetupDiagnostic(err); got != " stage="+tc.stage+" reason="+tc.reason {
			t.Errorf("unexpected diagnostic: %q", got)
		}
	}
	for _, e := range []error{nil, errors.New("private"), &SetupError{Stage: "address", Reason: "private"}, &SetupError{Stage: "private", Reason: "timeout"}} {
		if got := SetupDiagnostic(e); got != "" {
			t.Errorf("unexpected diagnostic: %q", got)
		}
	}
}
