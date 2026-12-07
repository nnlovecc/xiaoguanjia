package main

import (
	"fyne.io/systray"
)

func runTray(app *App) {
	systray.Run(func() {
		systray.SetIcon(iconICO)
		systray.SetTitle("小管家")
		systray.SetTooltip("小管家 — 备忘 · 密码 · 订阅提醒")
		systray.SetOnTapped(func() {
			app.showWindow()
		})

		mOpen := systray.AddMenuItem("打开小管家", "显示主窗口")
		mLock := systray.AddMenuItem("锁定保险箱", "立即锁定账号密码保险箱")
		systray.AddSeparator()
		mQuit := systray.AddMenuItem("退出", "完全退出小管家")

		go func() {
			for {
				select {
				case <-mOpen.ClickedCh:
					app.showWindow()
				case <-mLock.ClickedCh:
					app.lockVault()
				case <-mQuit.ClickedCh:
					app.quit()
					return
				}
			}
		}()
	}, func() {})
}
