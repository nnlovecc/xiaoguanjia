# 小管家

备忘录、加密保险箱与订阅到期提醒，Go + Wails 桌面版 + 网页版，本地版与网页版双向同步。

## 下载（v1.1.1）

- **Windows 桌面版**：[xiaoguanjia.exe](https://github.com/nnlovecc/xiaoguanjia/releases/download/v1.1.1/xiaoguanjia.exe)，下载直接运行
- **网页版部署包**：[xiaoguanjia-server-v1.1.1.zip](https://github.com/nnlovecc/xiaoguanjia/releases/download/v1.1.1/xiaoguanjia-server-v1.1.1.zip)，内含 Linux amd64 / arm64 两套服务器程序与部署说明，按服务器架构选一套
- 全部版本见 [Releases](https://github.com/nnlovecc/xiaoguanjia/releases)

## 仓库结构

| 路径 | 说明 |
|---|---|
| 根目录 `*.go`（`main.go`、`app.go`、`sync.go` 等） | Windows 桌面版（Wails）入口与本地逻辑 |
| `server/` | **网页版后端**（Go + MySQL），提供网页界面与同步接口，附件接口也在此 |
| `frontend/` | 桌面版与网页版**共用**的前端（`app.js` / `style.css` / `index.html`），网页版由 `server/` 内嵌提供 |
| `internal/` | 两版共用逻辑：加密、本地存储、提醒、同步客户端等 |
| `server-package/`、`server-package-arm64/` | 网页版部署包模板（部署说明、config 示例、systemd、Docker），区别只在放入的二进制架构 |

## 功能

- **备忘录**：快速记事，支持搜索；桌面版与网页版都可插入图片与附件（粘贴图片、上传文件，单个上限 10MB、每条最多 20 个，加密存储，开启同步后双向同步，离线可用）
- **保险箱**：账号密码零知识加密保存，主密码 PBKDF2（60 万次迭代）+ AES-GCM 加密，主密码忘记无法恢复
- **订阅提醒**：订阅到期前提醒，支持邮件 / Server酱 / IYUU 三个通道，可选本地版发送或服务器发送（电脑关机也能提醒）
- **双向同步**：本地版与网页版通过 UUID + UTC 时间戳（LWW）+ tombstone 同步，数据只存密文

## 桌面版（Windows）

需要 Go 与 Wails v2：

```bash
# 先生成 Windows 图标/清单资源（否则 exe 无图标），产物 rsrc_windows_amd64.syso 已在仓库中
# go run github.com/akavel/rsrc@latest -arch amd64 -ico icon.ico -manifest app.manifest -o rsrc_windows_amd64.syso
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
