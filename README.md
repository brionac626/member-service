# `member-service`

最小化會員管理與身份驗證微服務（Headless API），屬於三 Repo 架構之核心後端服務：

* 架構文件與 OpenAPI 3.1 契約中樞：[`brionac626/member-system-demo`](https://github.com/brionac626/member-system-demo)
* 互動式 API 文件：[`https://brionac626.github.io/member-system-demo/api-docs.html`](https://brionac626.github.io/member-system-demo/api-docs.html)
* MVP 前端展示與管理台：[`brionac626/member-web-mvp`](https://github.com/brionac626/member-web-mvp)（階段三）

---

## 技術棧與版本

* **Go**：`1.27.5`
* **HTTP Router**：`chi/v5`
* **Database**：PostgreSQL 19（Neon 最新支援版本，向下相容 PostgreSQL 18 / GCP Cloud SQL），使用 `pgx/v5` + `sqlc` + `goose/v3`
* **JWT / JWKS**：**Ed25519 (`EdDSA`)**（`lestrrat-go/jwx/v2`），透過 `GET /.well-known/jwks.json` 支援下游微服務本地離線驗簽
* **Auth（v1）**：6 位數 Email OTP（Resend REST API）＋ Google OAuth 2.0 (PKCE)
* **RBAC 與稽核**：嚴格區分 `/v1/users/me` 與 `/v1/admin/*`；所有認證與寫入操作皆在同一個 PostgreSQL ACID Transaction 內寫入 `audit_logs`

---

## 本地快速啟動（Docker Compose）

一鍵啟動 **PostgreSQL 19**、自動套用 Migration 並啟動 `member-service`（`EMAIL_PROVIDER=console` 會將 6 位數 OTP 印於容器 Log）：

```bash
docker compose up --build
```

驗證服務健康與 JWKS：

```bash
curl http://localhost:8080/healthz
curl http://localhost:8080/.well-known/jwks.json
```

---

## 本地開發與測試

### 1. 準備環境變數
```bash
cp .env.example .env
```

### 2. 產生正式用 Ed25519 私鑰（PKCS#8 PEM）
```bash
openssl genpkey -algorithm ED25519 -out ed25519-private.pem
# 轉成單行 \n 格式注入 JWT_PRIVATE_KEY_PEM 環境變數（切勿提交至 Git）
awk 'NF {sub(/\r/, ""); printf "%s\\n",$0;}' ed25519-private.pem
```

### 3. 執行 Migration（請使用 Neon Direct URL）
```bash
DATABASE_DIRECT_URL="postgres://..." make migrate-up
```

### 4. 執行單元與真實 PostgreSQL 19 整合測試
```bash
# 僅單元測試
make test-unit

# 完整單元 + 真實 PostgreSQL 19 整合測試
TEST_DATABASE_URL="postgres://postgres:postgres@localhost:5432/member_service?sslmode=disable" make test
```

### 5. 重新產生 `sqlc` 查詢層
```bash
docker run --rm -u "$(id -u):$(id -g)" -v "$(pwd):/src" -w /src sqlc/sqlc:latest generate
```

---

## Neon PostgreSQL 19 與 GCP Cloud Run 部署指南

### 1. Neon 資料庫設定
1. 於 Neon 建立專案時，Region 選擇 **AWS Asia Pacific (Singapore) `aws-ap-southeast-1`**，Postgres 版本選擇 **PostgreSQL 19**（或 18）。
2. 取得兩組連線字串：
   * **Direct connection**（無 `-pooler`）：用於執行 `migrate up`。
   * **Pooled connection**（含 `-pooler`）：填入 Cloud Run 的 `DATABASE_URL`，並設定 `DB_SIMPLE_PROTOCOL=true`。

### 2. GCP Cloud Run 部署範例（新加坡 `asia-southeast1`）
```bash
gcloud run deploy member-service \
  --source . \
  --region asia-southeast1 \
  --allow-unauthenticated \
  --min-instances 0 \
  --max-instances 5 \
  --set-env-vars "APP_ENV=production,DB_SIMPLE_PROTOCOL=true,EMAIL_PROVIDER=resend,COOKIE_SECURE=true,JWT_KEY_ID=key-2026-12" \
  --set-secrets "DATABASE_URL=member-db-url:latest,JWT_PRIVATE_KEY_PEM=member-jwt-key:latest,OTP_PEPPER=member-otp-pepper:latest,RESEND_API_KEY=member-resend-key:latest,GOOGLE_CLIENT_SECRET=member-google-secret:latest"
```

> **資安提醒**：請務必於 GitHub Repository Settings 啟用 **Secret Scanning** 與 **Push Protection**，絕不將任何真實憑證寫入版控。
