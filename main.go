package main

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"

	"github.com/gen2brain/beeep"
	wails "github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"xiaoguanjia/frontend"
	"xiaoguanjia/internal/store"
)

//go:embed icon.png
var iconPNG []byte

//go:embed icon.ico
var iconICO []byte

func main() {
	logLine(fmt.Sprintf("main start, args=%v", os.Args))

	dataDir, err := appDataDir()
	if err != nil {
		logLine("appDataDir failed: " + err.Error())
		fatalEarly(err)
		diagPause()
		return
	}
	logLine("data dir: " + dataDir)

	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprintf("程序出错：%v", r)
			logLine("PANIC: " + msg + "\n" + string(debug.Stack()))
			fatalEarly(fmt.Errorf("%s\n\n详情已写入数据文件夹的 app.log", msg))
			diagPause()
		}
	}()

	st, err := store.Open(filepath.Join(dataDir, "data.db"))
	if err != nil {
		logLine("store open failed: " + err.Error())
		fatalEarly(err)
		diagPause()
		return
	}
	defer st.Close()
	logLine("store opened")

	app := NewApp(st, dataDir)
	app.loadSettings()
	logLine("settings loaded")

	go runTray(app)

	err = wails.Run(&options.App{
		Title:       "小管家",
		Width:       1120,
		Height:      740,
		MinWidth:    920,
		MinHeight:   600,
		StartHidden: hasArg("--tray"),
		AssetServer: &assetserver.Options{Assets: frontend.FS},
		OnStartup:   app.startup,
		OnBeforeClose: func(ctx context.Context) bool {
			return app.beforeClose(ctx)
		},
		Bind: []interface{}{app},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "xiaoguanjia-single-instance",
			OnSecondInstanceLaunch: func(data options.SecondInstanceData) {
				app.showWindow()
			},
		},
		Windows: &windows.Options{
			WebviewUserDataPath: filepath.Join(dataDir, "webview"),
			Theme:               windows.SystemDefault,
		},
	})
	if err != nil {
		logLine("wails run failed: " + err.Error())
		fatalEarly(err)
		diagPause()
	}
}

func fatalEarly(err error) {
	_ = beeep.Alert("小管家", "启动失败："+err.Error(), "")
	fmt.Fprintln(os.Stderr, err)
}

func appendLog(dir, line string) {
	f, err := os.OpenFile(filepath.Join(dir, "app.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), line)
}

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

var logDirOnce sync.Once
var logDir string

// logLine writes to app.log in the data directory
// (%APPDATA%\XiaoGuanJia) — never next to the exe — and, in diagnostic
// builds, also prints to the console.
func logLine(line string) {
	logDirOnce.Do(func() {
		if dir, err := appDataDir(); err == nil {
			logDir = dir
		}
	})
	if logDir != "" {
		appendLog(logDir, line)
	}
	if diagnostic {
		fmt.Println(line)
	}
}

func appDataDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "XiaoGuanJia")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func hasArg(want string) bool {
	for _, a := range os.Args[1:] {
		if a == want {
			return true
		}
	}
	return false
}
