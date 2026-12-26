# Aegis

<p align="center">
  <strong>繁體中文</strong> | <a href="README.en.md">English</a>
</p>

<p align="center">
  整合 <strong>AdGuard Home</strong>、<strong>sing-box</strong> 與 <strong>nftables 防火牆</strong> 的安全閘道（Security Gateway）
</p>

---

Aegis 基於 [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) 開發，整合了 `sing-box` 代理核心與 `nftables` 防火牆管理，提供統一的 Web 管理介面（內嵌於單一二進位檔中）與開箱即用的 `systemd` 部署範本。

## 主要功能

- **DNS 過濾與廣告攔截（AdGuard Home）**：完整保留 AdGuard Home 的 DNS 過濾、查詢記錄、統計儀表板、客戶端管理與加密 DNS 能力。
- **sing-box 整合管理（`internal/singbox`）**：
  - 動態產生 `sing-box` JSON 設定檔與程序生命週期管理（啟動 / 停止 / 重啟 / 狀態查詢）
  - 規則集訂閱（`.srs`）同步與自動更新
  - Cloudflare WARP 設定產生與連線檢測
  - `sing-box` 核心版本檢查與自動更新
  - 出口流量與統計資訊
- **nftables 防火牆管理（`internal/firewall`）**：
  - 速率限制（Rate Limit）、ICMP Flood 防護、封鎖私有網段等規則設定
  - 規則驗證、動態渲染與一鍵套用 / 移除
- **現代化 Web UI（`client/`）**：
  - 內建 Overview 總覽、Dashboard 儀表板、Protection Engine、sing-box 與 Firewall 設定頁面
  - 支援淺色 / 深色主題切換
  - 前端靜態資源透過 `go:embed` 直接打包進單一二進位檔

## 目錄結構

```text
.
├── client/                  # React / TypeScript 前端介面（建置後內嵌進二進位檔）
├── internal/
│   ├── firewall/            # nftables 防火牆設定與管理
│   ├── singbox/             # sing-box 設定產生、規則同步、WARP、更新與統計
│   └── home/                # HTTP 控制 API（含 control_singbox.go、control_firewall.go）
├── scripts/
│   └── tproxy-incus.sh      # TProxy / Incus 環境輔助腳本
├── systemd/
│   └── aegis.service        # systemd 服務設定檔
└── Makefile                 # 建置、測試與檢查指令
```

## 從原始碼建置

### 前置需求

- Go（請參考 [go.mod](go.mod) 指定版本）
- Node.js 與 npm

### 建置指令

```bash
# 安裝依賴並完整建置（前端 + Go 後端）
make build

# 快速建置（跳過依賴安裝）
make quick-build

# 個別執行
make js-build
make go-build
```

## systemd 部署

專案提供預設的 systemd unit 檔案：[systemd/aegis.service](systemd/aegis.service)。

```bash
# 1. 建立目錄並放置二進位檔
sudo mkdir -p /opt/aegis
sudo cp dist/aegis /opt/aegis/aegis
sudo chmod +x /opt/aegis/aegis

# 2. 安裝並啟動 systemd 服務
sudo cp systemd/aegis.service /etc/systemd/system/aegis.service
sudo systemctl daemon-reload
sudo systemctl enable --now aegis

# 3. 查看服務狀態與日誌
sudo systemctl status aegis
sudo journalctl -u aegis -f
```

預設啟動參數說明（定義於 `systemd/aegis.service`）：
- 工作目錄與設定檔：`/opt/aegis`、`/opt/aegis/AdGuardHome.yaml`
- Web 管理介面位址：`--web-addr 0.0.0.0:8080`
- 首次安裝精靈連接埠：`ADGUARD_HOME_DEFAULT_WEB_PORT=8080`
- 以 `root` 權限執行（需要 `CAP_NET_ADMIN` 以管理 TUN 裝置與 `nftables`）

## 管理 API 總覽

除了原有 AdGuard Home API 之外，Aegis 新增了以下端點：

### sing-box API

| 方法 | 路徑 | 說明 |
| --- | --- | --- |
| `GET` | `/control/singbox/status` | 查詢 sing-box 執行狀態 |
| `GET` | `/control/singbox/config` | 取得 sing-box 設定 |
| `POST` | `/control/singbox/config/update` | 更新 sing-box 設定 |
| `POST` | `/control/singbox/start` | 啟動 sing-box |
| `POST` | `/control/singbox/stop` | 停止 sing-box |
| `POST` | `/control/singbox/restart` | 重啟 sing-box |
| `POST` | `/control/singbox/update/check` | 檢查核心更新 |
| `POST` | `/control/singbox/update/perform` | 執行核心更新 |
| `POST` | `/control/singbox/sync_rules` | 同步規則集訂閱 |
| `POST` | `/control/singbox/warp/generate` | 產生 WARP 設定 |
| `POST` | `/control/singbox/warp/check` | 檢查 WARP 狀態 |

### Firewall API

| 方法 | 路徑 | 說明 |
| --- | --- | --- |
| `GET` | `/control/firewall/status` | 查詢防火牆狀態 |
| `GET` | `/control/firewall/config` | 取得防火牆設定 |
| `POST` | `/control/firewall/config/update` | 更新防火牆設定 |
| `POST` | `/control/firewall/apply` | 套用防火牆規則 |
| `POST` | `/control/firewall/remove` | 移除防火牆規則 |

## 測試與檢查

```bash
make test       # 執行前端與 Go 測試
make go-test    # 執行 Go 測試（含 race detector）
make js-test    # 執行前端測試
make lint       # 執行前端與 Go 程式碼檢查
```

## 授權與致謝

本專案基於 [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) 修改，遵循原始授權條款，詳見 [LICENSE.txt](LICENSE.txt)。
