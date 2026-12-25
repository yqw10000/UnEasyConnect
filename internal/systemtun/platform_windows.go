//go:build windows

package systemtun

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
)

func backgroundCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return cmd
}

// Redirected netsh output can use the Windows OEM code page (e.g. CP936).
func commandText(out []byte) string {
	if !utf8.Valid(out) {
		const cpOEM = 1
		buf := make([]uint16, len(out))
		if n, err := windows.MultiByteToWideChar(cpOEM, 0, &out[0], int32(len(out)), &buf[0], int32(len(buf))); err == nil && n > 0 {
			return strings.TrimSpace(windows.UTF16ToString(buf[:n]))
		}
	}
	return strings.TrimSpace(string(out))
}

func command(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := backgroundCommand(ctx, name, args...).CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s: %w", name, ctx.Err())
		}
		return fmt.Errorf("%s: %w: %s", name, err, commandText(out))
	}
	return nil
}
func CheckSupport() error { return nil } // Wintun creation reports missing driver or elevation.
var deviceSequence atomic.Uint64

func createDevice(ip netip.Addr, p Plan) (d tun.Device, name string, err error) {
	if err = ensureWintun(); err != nil {
		err = windowsSetupError("wintun", "加载 Wintun", err)
		return
	}
	d, err = tun.CreateTUN(fmt.Sprintf("UnEasyConnect-%d-%d", os.Getpid(), deviceSequence.Add(1)), 1400)
	if err != nil {
		err = windowsSetupError("adapter", "创建 Wintun 虚拟网卡", err)
		return
	}
	ok := false
	defer func() {
		if !ok {
			d.Close()
		}
	}()
	name, err = d.Name()
	if err != nil {
		err = windowsSetupError("adapter", "读取虚拟网卡名称", err)
		return
	}
	if err = command("netsh", "interface", "ipv4", "set", "address", "name="+name, "source=static", "address="+ip.String(), "mask=255.255.255.255", "store=active"); err != nil {
		err = windowsSetupError("address", "设置虚拟 IP "+ip.String(), err)
		return
	}
	if err = addRoutes(d, name, p.Routes); err != nil {
		err = windowsSetupError("route", "添加路由", err)
		return
	}
	ok = true
	return
}
func AddRoute(name string, ip netip.Addr) error {
	return command("netsh", "interface", "ipv4", "add", "route", "prefix="+ip.String()+"/32", "interface="+name, "store=active")
}

var (
	modIPHlpAPI                  = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeIpForwardEntry = modIPHlpAPI.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2    = modIPHlpAPI.NewProc("CreateIpForwardEntry2")
)

const (
	afInet                   = 2
	errorObjectAlreadyExists = 5010
)

/**
 * rawSockaddrInet 对应 Windows SDK 中的 SOCKADDR_INET 联合体（28 字节，4 字节对齐）。
 */
type rawSockaddrInet struct {
	Family uint16
	Data   [26]byte
}

/**
 * ipAddressPrefix 对应 Windows SDK 中的 IP_ADDRESS_PREFIX 结构体（32 字节）。
 */
type ipAddressPrefix struct {
	Prefix       rawSockaddrInet
	PrefixLength uint8
	_            [3]byte
}

/**
 * mibIPForwardRow2 对应 Windows SDK 中的 MIB_IPFORWARD_ROW2 结构体（104 字节）。
 */
type mibIPForwardRow2 struct {
	InterfaceLuid        uint64
	InterfaceIndex       uint32
	DestinationPrefix    ipAddressPrefix
	NextHop              rawSockaddrInet
	SitePrefixLength     uint8
	_                    [3]byte
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               uint32
}

/**
 * buildIPv4ForwardRow 构造指定网卡 LUID 与 IPv4 网段对应的直连路由条目。
 */
func buildIPv4ForwardRow(luid uint64, prefix netip.Prefix) (mibIPForwardRow2, error) {
	var row mibIPForwardRow2
	if err := procInitializeIpForwardEntry.Find(); err != nil {
		return row, fmt.Errorf("加载系统路由初始化接口失败：%w", err)
	}
	procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	addr4 := prefix.Addr().As4()
	row.InterfaceLuid = luid
	row.DestinationPrefix.Prefix.Family = afInet
	copy(row.DestinationPrefix.Prefix.Data[2:6], addr4[:])
	row.DestinationPrefix.PrefixLength = uint8(prefix.Bits())
	row.NextHop.Family = afInet
	row.Metric = 0
	return row, nil
}

/**
 * addRoutes 批量写入 IPv4 系统路由，优先通过 iphlpapi.dll 直接调用内核接口以避免大量 netsh 进程超时。
 */
func addRoutes(d tun.Device, name string, routes []netip.Prefix) error {
	native, ok := d.(*tun.NativeTun)
	if !ok {
		for _, r := range routes {
			if err := command("netsh", "interface", "ipv4", "add", "route", "prefix="+r.String(), "interface="+name, "store=active"); err != nil {
				return err
			}
		}
		return nil
	}
	if err := procCreateIpForwardEntry2.Find(); err != nil {
		return fmt.Errorf("加载系统路由写入接口失败：%w", err)
	}
	luid := native.LUID()
	for _, r := range routes {
		row, err := buildIPv4ForwardRow(luid, r)
		if err != nil {
			return err
		}
		ret, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
		if ret != 0 && ret != errorObjectAlreadyExists {
			return fmt.Errorf("添加系统路由 %s 失败：%w", r.String(), syscall.Errno(ret))
		}
	}
	return nil
}
func configureDNS(name string, p Plan) (func() error, error) {
	cleanup, err := configureWindowsDNS(name, p)
	return cleanup, windowsSetupError("dns", "配置系统 DNS", err)
}
func configureWindowsDNS(name string, p Plan) (func() error, error) {
	if len(p.Mappings) > 0 {
		if err := nrpt("recover", "", "", nil); err != nil {
			return nil, err
		}
	}
	if len(p.Domains) > 0 && len(p.DNS) > 0 {
		// The interface name is generated locally; domains were validated by Normalize.
		marker := "UnEasyConnect-" + name
		cleanup := func() error {
			return command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq '"+marker+"' } | Remove-DnsClientNrptRule -Force")
		}
		servers := []string{}
		for _, ip := range p.DNS {
			servers = append(servers, "'"+ip.String()+"'")
		}
		for _, domain := range p.Domains {
			var namespaces []string
			if !slices.Contains(p.Mappings, domain) {
				namespaces = append(namespaces, "'"+domain+"'")
			}
			if !slices.Contains(p.Mappings, "."+domain) {
				namespaces = append(namespaces, "'."+domain+"'")
			}
			if len(namespaces) == 0 {
				continue
			}
			namespace := strings.Join(namespaces, ",")
			script := "Add-DnsClientNrptRule -Namespace " + namespace + " -NameServers " + strings.Join(servers, ",") + " -DisplayName '" + marker + "' -ErrorAction Stop"
			if err := command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
				cleanup()
				return nil, err
			}
		}
		return cleanup, nil
	}

	cleanup := func() error {
		return command("netsh", "interface", "ipv4", "delete", "dnsservers", "name="+name, "all")
	}
	if len(p.DNS) == 0 {
		return func() error { return nil }, nil
	}
	for i, ip := range p.DNS {
		verb := "add"
		if i == 0 {
			verb = "set"
		}
		args := []string{"interface", "ipv4", verb, "dnsservers", "name=" + name, "address=" + ip.String(), "validate=no"}
		if i == 0 {
			args = append(args, "source=static")
		}
		if err := command("netsh", args...); err != nil {
			cleanup()
			return nil, err
		}
	}
	return cleanup, nil
}
