//go:build !linux

package main

import (
	"embed"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"wdtt-desktop/backend"
	"wdtt-desktop/vkweb"
	"wdtt-desktop/wailsui"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed assets/server/deploy.sh
var deployScript []byte

//go:embed assets/server/wdtt-server
var serverBinary []byte

//go:embed assets/icons/icon.png
var trayIcon []byte

func main() {
	// Окна и авторизация VK. backend от Wails и WebView2 не зависит.
	backend.SetUI(wailsui.Runtime{})
	backend.SetAuthUI(vkweb.UI{})
	// Если процесс запущен предыдущей версией во время обновления — ждём её выхода,
	// чтобы SingleInstanceLock и канал управления освободились без гонки.
	backend.WaitForParentExitIfRequested(os.Args[1:])
	// Без прав администратора туннель не поднять: передаём запуск задаче
	// планировщика (без UAC) или уже запущенному окну.
	backend.RequestConnectIfFlagged(os.Args[1:])
	// Установлена служба — окну права не нужны: туннель держит она.
	thin := backend.ServiceAvailable()
	if !thin && backend.HandOffIfNotElevated() {
		return
	}
	backend.InstallCrashLog()
	backend.InstallStartupLog()
	// Если в фоне уже скачано и проверено обновление — тихо подменяем бинарники
	// до старта окна и VPN, и сразу запускаем новую версию.
	if !thin && backend.ApplyPendingUpdateOnStartup(os.Args[1:]) {
		return
	}
	backend.Init(deployScript, serverBinary)
	newApp := backend.NewApp
	if thin {
		newApp = backend.NewThinApp
	}
	app := newApp(trayIcon)

	err := wails.Run(&options.App{
		Title:     "WDTT",
		Width:     900,
		Height:    600,
		MinWidth:  800,
		MinHeight: 550,
		Frameless: false,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 255, G: 255, B: 255, A: 1},
		OnStartup:        app.Startup,
		OnShutdown:       app.Shutdown,
		OnBeforeClose:    app.OnBeforeClose,
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId:               "wdtt-desktop-3f6c2a1e",
			OnSecondInstanceLaunch: func(options.SecondInstanceData) { app.OnSecondInstance() },
		},
		Bind:             []interface{}{app},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
		},
		Linux: &linux.Options{
			ProgramName: "WDTT",
		},
	})
	if err != nil {
		panic(err)
	}
}

