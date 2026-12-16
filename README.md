# 小管家

备忘录、加密保险箱与订阅到期提醒，Go + Wails 桌面版 + 网页版，本地版与网页版双向同步。

## 功能

- **备忘录**：快速记事，支持搜索；桌面版与网页版都可插入图片与附件（粘贴图片、上传文件，单个上限 10MB、每条最多 20 个，加密存储，开启同步后双向同步，离线可用）
- **保险箱**：账号密码零知识加密保存，主密码 PBKDF2（60 万次迭代）+ AES-GCM 加密，主密码忘记无法恢复
- **订阅提醒**：订阅到期前提醒，支持邮件 / Server酱 / IYUU 三个通道，可选本地版发送或服务器发送（电脑关机也能提醒）
- **双向同步**：本地版与网页版通过 UUID + UTC 时间戳（LWW）+ tombstone 同步，数据只存密文

## 桌面版（Windows）

需要 Go 与 Wails v2：

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags "desktop,production" -ldflags "-H=windowsgui -s -w" -o 小管家.exe .
```

桌面数据在 `%APPDATA%\XiaoGuanJia\data.db`。替换新版 exe 前先退出旧版。

## 网页版（服务器）

程序在 `server/`，数据存 MySQL，默认监听 `127.0.0.1:8787`，用宝塔或 nginx 反代 + HTTPS 对外提供。

```bash
GOOS=linux GOARCH=arm64 go build -o xiaoguanjia-server ./server
```

部署步骤见 `server-package/部署说明.md`（宝塔 / Docker 两种方式）。

首次启动前，把 `server-package/config.example.json` 复制为 `config.json`，填好数据库连接串；
`server_secret` 留空，首次启动会自动生成，**生成后不要再改**，否则已保存的设置（邮箱授权码等）会读不出来。
`config.json` 已在 `.gitignore` 中，绝不要提交到仓库。

## 升级

覆盖新版程序文件后重启服务即可，数据库结构会自动升级。

## 许可证

MIT License，见 [LICENSE](LICENSE)。
