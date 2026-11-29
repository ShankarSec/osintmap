//go:build windows

package logger

import (
	"sync"
	"syscall"
	"unsafe"
)

var (
	once sync.Once
	ok   bool
)

// enableANSI turns on virtual-terminal processing so colours work in
// Windows 10+ consoles. If it fails we simply print without colour.
func enableANSI() bool {
	once.Do(func() {
		k := syscall.NewLazyDLL("kernel32.dll")
		get := k.NewProc("GetConsoleMode")
		set := k.NewProc("SetConsoleMode")
		ok = true
		for _, std := range []int{syscall.STD_OUTPUT_HANDLE, syscall.STD_ERROR_HANDLE} {
			h, err := syscall.GetStdHandle(std)
			if err != nil {
				ok = false
				continue
			}
			var mode uint32
			if r, _, _ := get.Call(uintptr(h), uintptr(unsafe.Pointer(&mode))); r == 0 {
				ok = false
				continue
			}
			if r, _, _ := set.Call(uintptr(h), uintptr(mode|0x0004)); r == 0 {
				ok = false
			}
		}
	})
	return ok
}
