//go:build windows

package systemtun

import (
	"net/netip"
	"testing"
	"unsafe"
)

/**
 * TestBuildIPv4ForwardRow 验证 MIB_IPFORWARD_ROW2 结构体内存布局与 Windows iphlpapi.dll 一致。
 */
func TestBuildIPv4ForwardRow(t *testing.T) {
	if got := unsafe.Sizeof(mibIPForwardRow2{}); got != 104 {
		t.Fatalf("mibIPForwardRow2 大小异常：got %d, want 104", got)
	}
	prefix := netip.MustParsePrefix("10.20.30.0/24")
	const testLUID uint64 = 0x1122334455667788
	row, err := buildIPv4ForwardRow(testLUID, prefix)
	if err != nil {
		t.Fatalf("构造路由条目失败：%v", err)
	}
	if row.InterfaceLuid != testLUID {
		t.Fatalf("InterfaceLuid 不匹配：got %#x, want %#x", row.InterfaceLuid, testLUID)
	}
	if row.DestinationPrefix.Prefix.Family != afInet {
		t.Fatalf("目的地址族不匹配：got %d, want %d", row.DestinationPrefix.Prefix.Family, afInet)
	}
	if got := [4]byte(row.DestinationPrefix.Prefix.Data[2:6]); got != [4]byte{10, 20, 30, 0} {
		t.Fatalf("目的地址字节不匹配：got %v", got)
	}
	if row.DestinationPrefix.PrefixLength != 24 {
		t.Fatalf("前缀长度不匹配：got %d, want 24", row.DestinationPrefix.PrefixLength)
	}
	if row.NextHop.Family != afInet {
		t.Fatalf("下一跳地址族不匹配：got %d, want %d", row.NextHop.Family, afInet)
	}
	if row.ValidLifetime != 0xffffffff || row.PreferredLifetime != 0xffffffff {
		t.Fatalf("InitializeIpForwardEntry 默认生命周期异常：valid=%#x preferred=%#x", row.ValidLifetime, row.PreferredLifetime)
	}
	if row.SitePrefixLength != 255 {
		t.Fatalf("InitializeIpForwardEntry 默认 SitePrefixLength 异常：got %d, want 255", row.SitePrefixLength)
	}
}
