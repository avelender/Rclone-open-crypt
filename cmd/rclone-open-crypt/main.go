//go:build windows

package main

//go:generate go run github.com/akavel/rsrc@latest -manifest app.manifest -ico app.ico -o rsrc.syso

import (
	"os"
	"runtime"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/win"

	"github.com/avelender/Rclone-open-crypt/internal/app"
)

func main() {
	runtime.LockOSThread()
	_, _ = win.CoInitializeEx(co.COINIT_APARTMENTTHREADED | co.COINIT_DISABLE_OLE1DDE)

	initialPath := ""
	if len(os.Args) > 1 {
		initialPath = os.Args[1]
	}
	code := app.Run(initialPath)

	win.CoUninitialize()
	os.Exit(code)
}
