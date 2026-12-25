package systemtun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// SetupError carries the failing Windows operation across the desktop helper
// boundary. The wrapped, local-only message may contain network addresses.
type SetupError struct {
	Stage  string
	Reason string
	Err    error `json:"-"`
}

func (e *SetupError) Error() string { return e.Err.Error() }
func (e *SetupError) Unwrap() error { return e.Err }

// SetupDiagnostic accepts only known labels, including on replies from the helper.
func SetupDiagnostic(err error) string {
	var e *SetupError
	if !errors.As(err, &e) {
		return ""
	}
	switch e.Stage {
	case "wintun", "adapter", "address", "route", "dns":
	default:
		return ""
	}
	switch e.Reason {
	case "already_exists", "access_denied", "timeout", "other":
	default:
		return ""
	}
	return " stage=" + e.Stage + " reason=" + e.Reason
}

func windowsSetupError(stage, operation string, err error) error {
	if err == nil {
		return nil
	}
	reason, hint := "other", ""
	text := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		reason, hint = "timeout", "，操作超时，请稍后重试"
	case errors.Is(err, os.ErrPermission), strings.Contains(text, "access is denied"), strings.Contains(text, "requires elevation"), strings.Contains(text, "拒绝访问"), strings.Contains(text, "需要提升"):
		reason, hint = "access_denied", "，请确认已授予管理员权限"
	case errors.Is(err, os.ErrExist), strings.Contains(text, "already exists"), strings.Contains(text, "已存在"), strings.Contains(text, "已經存在"):
		reason = "already_exists"
		switch stage {
		case "address":
			hint = "，该地址可能已被其他网卡占用。请检查其他 VPN 是否仍在运行，断开冲突连接后重试"
		case "route":
			hint = "，请检查是否已有相同路由，或其他 VPN 是否仍在运行"
		case "adapter":
			hint = "，请检查是否存在同名虚拟网卡"
		}
	}
	return &SetupError{Stage: stage, Reason: reason, Err: fmt.Errorf("%s失败%s（%w）", operation, hint, err)}
}
