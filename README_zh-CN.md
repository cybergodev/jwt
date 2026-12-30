# Go JWT 库

[![Go 版本](https://img.shields.io/github/go-mod/go-version/cybergodev/jwt)](https://github.com/cybergodev/jwt/blob/main/go.mod)
[![pkg.go.dev](https://pkg.go.dev/badge/github.com/cybergodev/jwt.svg)](https://pkg.go.dev/github.com/cybergodev/jwt)
[![许可证](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

仅依赖 Go 标准库的 JWT 库：支持 HMAC、RSA、RSA-PSS、ECDSA 与 EdDSA（Ed25519）签名，内置令牌撤销、速率限制与加固的验证默认值，提供结构化配置 API。

**[English Documentation](README.md)** | **[www.cybergo.dev/jwt](https://www.cybergo.dev/jwt)**

---

## 核心特性

- **精简 API** —— 几行代码即可创建、验证和撤销令牌
- **输入验证** —— 长度限制、控制字符过滤、注入模式检测、解码侧 DoS 上限
- **性能** —— 热路径上的对象池与单遍声明编码（见[性能指南](docs/PERFORMANCE.md)）
- **零依赖** —— 完全基于 Go 标准库构建
- **线程安全** —— 所有 `Processor` 操作均 goroutine 安全（见[并发指南](docs/CONCURRENCY.md)）
- **多种算法** —— HMAC、RSA、RSA-PSS、ECDSA 和 EdDSA（Ed25519）签名方法

## 安装

需要 **Go 1.26** 或更高版本。

```bash
go get github.com/cybergodev/jwt
```

## 快速开始

### 最简配置（HMAC）

使用库最简单的方式 - 从 `DefaultConfig()` 开始：

```go
package main

import (
    "fmt"
    "log"

    "github.com/cybergodev/jwt"
)

func main() {
    // 从 DefaultConfig() 开始获取合理的默认值
    // 然后只自定义需要的字段
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"

    processor, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer processor.Close()

    // 创建用户声明
    claims := jwt.Claims{
        UserID:      "user123",
        Username:    "john_doe",
        Role:        "admin",
        SessionID:   "session_12345",
        Permissions: []string{"read", "write"},
    }

    // 创建令牌（传指针 - Claims 通过指针接收者实现 CustomClaims 接口）
    token, err := processor.Create(&claims)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("令牌:", token)

    // 验证令牌
    parsedClaims, err := processor.Parse(token)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("用户: %s, 角色: %s\n", parsedClaims.Username, parsedClaims.Role)

    // 撤销令牌（添加到黑名单）
    err = processor.Revoke(token)
    if err != nil {
        log.Printf("撤销失败: %v", err)
    }
}
```

### 完整配置（推荐生产环境使用）

需要完全配置控制的应用：

```go
package main

import (
    "fmt"
    "log"
    "time"

    "github.com/cybergodev/jwt"
)

func main() {
    // 使用 DefaultConfig() 作为起点
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
    cfg.AccessTokenTTL = 15 * time.Minute
    cfg.RefreshTokenTTL = 7 * 24 * time.Hour
    cfg.Issuer = "my-app"
    // HMAC 密钥下限：HS256/HS384/HS512 分别为 32/48/64 字节。示例密钥为
    // 44 字节，满足 HS256；使用 HS384/HS512 时请换更长的密钥。
    cfg.SigningMethod = jwt.SigningMethodHS256

    // 可选：启用速率限制
    cfg.EnableRateLimit = true
    cfg.RateLimitRate = 100
    cfg.RateLimitWindow = time.Minute

    // 可选：配置黑名单（以下为默认值；内置存储始终自动清理）
    cfg.Blacklist = jwt.BlacklistConfig{
        MaxSize:         100000,
        CleanupInterval: 5 * time.Minute,
    }

    processor, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer processor.Close()

    claims := jwt.Claims{
        UserID:   "user123",
        Username: "john_doe",
        Role:     "admin",
    }

    // 创建访问令牌（传指针）
    accessToken, err := processor.Create(&claims)
    if err != nil {
        log.Fatal(err)
    }

    // 创建刷新令牌（更长的 TTL）
    refreshToken, err := processor.CreateRefresh(&claims)
    if err != nil {
        log.Fatal(err)
    }

    // 验证令牌
    parsedClaims, err := processor.Parse(accessToken)
    if err != nil {
        log.Fatal("令牌无效")
    }
    fmt.Printf("用户: %s\n", parsedClaims.Username)

    // 使用刷新令牌获取新的访问令牌
    newAccessToken, err := processor.Refresh(refreshToken)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("新访问令牌:", newAccessToken[:50]+"...")

    // 撤销令牌
    err = processor.Revoke(accessToken)
    if err != nil {
        log.Printf("撤销失败: %v", err)
    }

    // 检查令牌是否已撤销
    isRevoked, err := processor.IsRevoked(accessToken)
    if err != nil {
        log.Printf("检查失败: %v", err)
    }
    fmt.Printf("令牌已撤销: %v\n", isRevoked)
}
```

### 非对称签名（RSA/ECDSA）

适用于需要公钥/私钥分离的分布式系统：

```go
package main

import (
    "crypto/rand"
    "crypto/rsa"
    "fmt"
    "log"

    "github.com/cybergodev/jwt"
)

func main() {
    // 生成 RSA 密钥对（生产环境请使用 2048+ 位密钥）
    privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
    if err != nil {
        log.Fatal(err)
    }

    // 使用 RSA 私钥创建处理器
    cfg := jwt.DefaultConfig()
    cfg.SigningKey = privateKey           // *rsa.PrivateKey 或 *ecdsa.PrivateKey
    cfg.SigningMethod = jwt.SigningMethodRS256
    cfg.Issuer = "my-secure-service"

    processor, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer processor.Close()

    claims := jwt.Claims{
        UserID:   "user123",
        Username: "john_doe",
        Role:     "admin",
    }

    token, err := processor.Create(&claims)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("RSA 令牌:", token[:50]+"...")

    // 验证令牌
    parsedClaims, err := processor.Parse(token)
    if err != nil {
        log.Fatal("令牌无效")
    }
    fmt.Printf("用户: %s\n", parsedClaims.Username)
}
```

使用 ECDSA 时，替换密钥生成部分和方法（ES256 使用 P-256 曲线；ES384/ES512 使用 P-384/P-521）：

```go
privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
if err != nil {
    log.Fatal(err)
}
cfg.SigningKey = privateKey // *ecdsa.PrivateKey
cfg.SigningMethod = jwt.SigningMethodES256
```

并在 import 中加入 `"crypto/ecdsa"` 和 `"crypto/elliptic"`。

Ed25519（EdDSA——确定性签名，固定 64 字节签名）：

```go
pub, priv, err := ed25519.GenerateKey(rand.Reader)
if err != nil {
    log.Fatal(err)
}
cfg.SigningKey = &priv // *ed25519.PrivateKey
cfg.SigningMethod = jwt.SigningMethodEdDSA
```

并在 import 中加入 `"crypto/ed25519"`。

> **VerificationKey**：对于仅验证的服务，可将 `cfg.VerificationKey` 设置为公钥。设置后，验证使用 `VerificationKey` 而非从 `SigningKey` 派生公钥。完整示例参见 [非对称签名示例](examples/04_asymmetric/main.go)。
>
> **VerificationKeys（kid 轮换）**：将 `cfg.VerificationKeys` 设置为 key-ID → 公钥 的映射，即可接受 `kid` 头命中条目的令牌——适用于验证密钥轮换期。无 `kid` 的令牌仍按 `VerificationKey` 验证。仅非对称算法；未知的 `kid` 以 `ErrUnknownKeyID` 拒绝。

### 自定义声明类型

适用于需要自定义声明类型的应用：

```go
package main

import (
    "errors"
    "fmt"
    "log"

    "github.com/cybergodev/jwt"
)

// 自定义声明类型
type MyClaims struct {
    UserID string   `json:"user_id"`
    TeamID string   `json:"team_id"`
    Roles  []string `json:"roles,omitempty"`
    jwt.RegisteredClaims
}

// GetRegisteredClaims 实现 jwt.CustomClaims 接口
func (c *MyClaims) GetRegisteredClaims() *jwt.RegisteredClaims {
    return &c.RegisteredClaims
}

// Validate 实现 jwt.CustomClaims 接口
func (c *MyClaims) Validate() error {
    if c.UserID == "" {
        return errors.New("user_id is required")
    }
    return nil
}

func main() {
    cfg := jwt.DefaultConfig()
    cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"

    processor, err := jwt.New(cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer processor.Close()

    // 使用自定义声明创建令牌
    claims := &MyClaims{
        UserID: "user123",
        TeamID: "team-abc",
        Roles:  []string{"admin", "developer"},
    }

    token, err := processor.Create(claims)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("令牌:", token[:50]+"...")

    // 使用自定义声明验证令牌
    // （失败时声明结构体会被重置为零值——不残留未验证数据）
    parsedClaims := &MyClaims{}
    result, err := processor.ParseInto(token, parsedClaims)
    if err != nil {
        log.Fatal("令牌无效")
    }
    fmt.Printf("用户ID: %s, 团队ID: %s\n", result.(*MyClaims).UserID, result.(*MyClaims).TeamID)
}
```

## 配置

### 配置选项

```go
cfg := jwt.DefaultConfig()

// === 签名配置（选择其一）===
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"  // 用于 HMAC 算法
// cfg.SecretKeyBytes = keyBytes                              // []byte 形式——两者只能设其一；New 后可自行清零原切片
cfg.SigningKey = privateKey                                  // 用于 RSA/ECDSA/Ed25519 (*rsa.PrivateKey、*ecdsa.PrivateKey 或 *ed25519.PrivateKey)
cfg.VerificationKey = publicKey                              // 可选：仅用于验证的公钥（无 kid 的令牌）
// cfg.VerificationKeys = map[string]any{"new-key-id": pub}  // 可选：按 kid 索引的验证密钥（密钥轮换；仅非对称算法）
cfg.SigningMethod = jwt.SigningMethodHS256                   // 见下表

// === 令牌设置 ===
cfg.AccessTokenTTL = 15 * time.Minute
cfg.RefreshTokenTTL = 7 * 24 * time.Hour
cfg.Issuer = "my-app"
cfg.ExpectedAudience = "my-api"                              // 可选：验证 aud 必须包含此值，留空则不验证
cfg.ExpectedSubject = "svc-a"                                // 可选：验证 sub 必须精确等于此值，留空则不验证
cfg.RequireExpiration = true                                 // 默认 true：验证令牌必须携带 exp，false 则不验证
cfg.RequireJTI = true                                        // 默认 true：验证令牌必须携带 jti，false 则不验证
cfg.RejectRefreshAsAccess = true                             // 默认 true：验证令牌不是刷新令牌，false 则不验证
cfg.RejectTypMismatch = true                                 // 默认 true：验证 typ 头（存在时）必须是 JWT，false 则不验证
cfg.RejectFutureIat = false                                  // 可选（默认 false）：拒绝 iat 超前 ClockSkew 以上的未来时间戳
// cfg.StrictTokenTypes = true                               // 可选（默认 false）：token_type 必须精确为 "access"（Parse）/ "refresh"（Refresh）
cfg.RotateRefreshTokens = true                               // 可选：一次性刷新令牌；签发新令牌前撤销旧令牌（默认 false）
cfg.ClockSkew = 30 * time.Second                             // 可选：exp/nbf/iat 时钟漂移容忍（默认 0）

// === 黑名单设置（嵌入在 Config 中）===
cfg.Blacklist = jwt.BlacklistConfig{
    MaxSize:          100000,           // 默认：100000
    CleanupInterval:  5 * time.Minute,  // 默认：5 * time.Minute
    OnActiveEviction: nil,              // 可选：仅内置存储生效——饱和逐出导致仍活跃的撤销被丢弃时触发一次（fail-open 时刻）；设置 Store 后忽略
    Store:            nil,              // 可选：自定义 BlacklistStore 实现
}

// === 速率限制 ===
cfg.EnableRateLimit = true
cfg.RateLimitRate = 100            // 每主体每窗口的最大请求数（默认：100）
cfg.RateLimitWindow = time.Minute  // 每用户速率限制窗口（默认：1 * time.Minute）
cfg.RateLimiter = nil              // 可选：自定义 RateLimitProvider 实现
cfg.EnableGlobalRateLimit = false  // 处理器级全局限流桶（默认：false）
cfg.GlobalRateLimitRate = 1000     // 默认：RateLimitRate 的 10 倍（上限 1000000）
cfg.GlobalRateLimitWindow = time.Minute

// === 时钟提供器（可选，用于测试）===
cfg.Clock = jwt.FixedClock{T: time.Now()}  // 默认使用 SystemClock

processor, err := jwt.New(cfg)
if err != nil {
    log.Fatal(err)
}
defer processor.Close()
```

### 生产环境安全清单

四个加固开关默认**开启**——本库铸造的每个令牌都携带 `exp`、`jti`、`token_type` 与 `typ:"JWT"`，签发与验证均使用本库的部署不受影响。这些开关约束的是外部签发的令牌；消费第三方令牌时请复核，将开关设为 `false` 即可恢复历史验收行为：

| 配置项 | 默认值 | 为何默认开启 | 何时关闭 |
|--------|--------|--------------|----------|
| `RequireExpiration` | `true` | 缺少 `exp` 的令牌永不过期（RFC 8725 §3.1） | 消费遗留签发方的无 exp 令牌 |
| `RequireJTI` | `true` | 缺少 `jti` 的令牌绕过所有撤销检查且无法被撤销 | 不使用撤销且消费无 jti 的令牌 |
| `RejectRefreshAsAccess` | `true` | 否则 7 天有效期的刷新令牌可通过 `Parse` 当作访问凭据使用 | 存在将刷新令牌投递到访问端点的遗留流程 |
| `RejectTypMismatch` | `true` | 拒绝 typ 头存在但不是 `JWT` 的令牌（RFC 8725 §3.11）——存在但非字符串或空字符串的 typ 视为存在；无 typ 头的令牌仍被接受 | 消费 RFC 9068 风格令牌（`typ: "at+jwt"`）或其他非 JWT typ 约定；注意旧版本铸造的令牌携带截断的 `typ: "JW"`，在该默认值下需重新签发 |

仍为可选开启（默认 `false`）：

| 配置项 | 建议值 | 原因 |
|--------|--------|------|
| `EnableRateLimit` | `true` | 每主体限流的 key 依次取 Subject → UserID → Username |
| `EnableGlobalRateLimit` | `true` | 处理器级兜底桶，防主体轮换绕过；同时覆盖无限流 key 的自定义 claims 类型 |

### 支持的签名方法

| 方法 | 类型 | 描述 |
|------|------|------|
| `SigningMethodHS256` | HMAC | SHA-256（默认；密钥 ≥ 32 字节） |
| `SigningMethodHS384` | HMAC | SHA-384（密钥 ≥ 48 字节） |
| `SigningMethodHS512` | HMAC | SHA-512（密钥 ≥ 64 字节） |
| `SigningMethodRS256` | RSA | SHA-256（2048+ 位密钥） |
| `SigningMethodRS384` | RSA | SHA-384（2048+ 位密钥） |
| `SigningMethodRS512` | RSA | SHA-512（2048+ 位密钥） |
| `SigningMethodPS256` | RSA-PSS | SHA-256（2048+ 位密钥，推荐优于 RS*） |
| `SigningMethodPS384` | RSA-PSS | SHA-384（2048+ 位密钥） |
| `SigningMethodPS512` | RSA-PSS | SHA-512（2048+ 位密钥） |
| `SigningMethodES256` | ECDSA | SHA-256（P-256 曲线） |
| `SigningMethodES384` | ECDSA | SHA-384（P-384 曲线） |
| `SigningMethodES512` | ECDSA | SHA-512（P-521 曲线） |
| `SigningMethodEdDSA` | EdDSA | Ed25519（确定性签名，固定 64 字节签名；用 `*ed25519.PrivateKey` 签名，`*ed25519.PublicKey` 验证） |

## 声明结构

### 内置声明

```go
claims := jwt.Claims{
    // 自定义字段
    UserID:      "user123",
    Username:    "john_doe",
    Role:        "admin",
    Permissions: []string{"read", "write"},
    Scopes:      []string{"api:read", "api:write"},
    SessionID:   "sess-abc123",
    ClientID:    "client-xyz789",

    // 额外字段（任意附加数据）
    Extra: map[string]any{
        "department": "engineering",
        "location":   "us-west",
    },

    // 标准 JWT 声明（嵌入 RegisteredClaims）
    // Issuer, Subject, Audience, ExpiresAt, NotBefore, IssuedAt, ID
}
```

> **Extra 字段限制**：`Extra` map 中的值支持 JSON 标量（`nil`、`bool`、`int`、`int64`、`float64`）、`string`、`[]string`，以及由这些标量组成的扁平 `[]any` 数组——与令牌解码产出的类型形状一致，解析后的声明可通过 `Create` 重新签发。嵌套 map 和嵌套数组在验证时会被拒绝。每个 map 最多 50 个键。

> **日志记录提示**：字符串声明值可合法包含制表符、换行符与回车符（其余控制字符在创建时即被拒绝）。将声明值写入日志前需先转义——`Username` 或 `Role` 中的换行符会在下游伪造日志行。

### 注册声明（标准 JWT）

| 字段 | JSON 键 | 描述 |
|------|---------|------|
| `Issuer` | `iss` | 令牌颁发者 |
| `Subject` | `sub` | 令牌主题 |
| `Audience` | `aud` | 目标受众（接受字符串或数组） |
| `ExpiresAt` | `exp` | 过期时间 |
| `NotBefore` | `nbf` | 生效时间 |
| `IssuedAt` | `iat` | 颁发时间 |
| `ID` | `jti` | 唯一令牌 ID |
| `TokenType` | `token_type` | `"access"` 或 `"refresh"`；由 `Create`/`CreateRefresh` 写入，刷新路径会检查 |

## HTTP 服务器集成

### Gin 框架

```go
func JWTMiddleware(processor *jwt.Processor) gin.HandlerFunc {
    return func(c *gin.Context) {
        authHeader := c.GetHeader("Authorization")
        token := strings.TrimPrefix(authHeader, "Bearer ")
        if token == authHeader {
            c.JSON(401, gin.H{"error": "无效的授权格式"})
            c.Abort()
            return
        }

        claims, err := processor.Parse(token)
        if err != nil {
            c.JSON(401, gin.H{"error": "无效令牌"})
            c.Abort()
            return
        }

        c.Set("user", claims)
        c.Next()
    }
}
```

### 标准库

```go
func loginHandler(processor *jwt.Processor) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        claims := jwt.Claims{
            UserID:   "user123",
            Username: "john_doe",
            Role:     "admin",
        }

        token, err := processor.Create(&claims)
        if err != nil {
            http.Error(w, err.Error(), http.StatusInternalServerError)
            return
        }

        json.NewEncoder(w).Encode(map[string]string{
            "access_token": token,
            "token_type":   "Bearer",
        })
    }
}

func protectedHandler(processor *jwt.Processor) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        authHeader := r.Header.Get("Authorization")
        tokenString := strings.TrimPrefix(authHeader, "Bearer ")
        if tokenString == authHeader {
            http.Error(w, "无效的授权格式", http.StatusUnauthorized)
            return
        }

        claims, err := processor.Parse(tokenString)
        if err != nil {
            http.Error(w, "无效令牌", http.StatusUnauthorized)
            return
        }

        json.NewEncoder(w).Encode(map[string]string{
            "message": "访问已授权",
            "user":    claims.Username,
            "role":    claims.Role,
        })
    }
}
```

## 安全特性

### 输入验证
- **密钥要求**：HS256/HS384/HS512 分别最少 32/48/64 字节（RFC 7518 §3.2），带熵验证
- **声明验证**：字符串长度限制、数组大小限制、控制字符过滤
- **模式检测**：阻止可疑模式（XSS、SQL 注入、路径遍历）
- **大小限制**：每个字符串字段最多 256 字节，每个数组 100 项（创建时），Extra 最多 50 个键
- **解析加固**：拒绝重复的 `alg` 头字段；声明数组在解码时最多 1000 个元素，Extra 映射合并后最多 1000 个条目；`ParseInto`/`RefreshInto` 失败时调用方声明结构体会被重置为零值，不残留未验证数据

### 令牌安全
- **算法验证**：严格的签名方法验证（防止算法混淆攻击）
- **头部加固**：拒绝重复的 `alg` 头、`crit` 参数（RFC 7515 §4.1.11）与不安全算法；忽略头部携带的密钥材料（`jku`/`x5c`）——密钥只来自配置。`kid` 头仅作为运维配置的 `VerificationKeys` 映射的索引使用（验证侧密钥轮换）；默认配置下 `kid` 同样被忽略
- **令牌撤销**：支持可配置清理的黑名单
- **过期强制**：自动验证 `exp` 和 `nbf` 声明；可选 `RejectFutureIat` 拒绝荒谬的未来 `iat` 时间戳（RFC 8725 §3.6）
- **颁发者/主体/受众验证**：颁发者验证始终开启（`Issuer` 为空时取默认值 `jwt-service`，无法关闭）；主体（`ExpectedSubject`）与受众（`ExpectedAudience`）验证可选

### 运营安全
- **速率限制**：令牌桶算法，每用户限制
- **线程安全**：所有操作都支持 goroutine 安全
- **安全清理**：处理器关闭时密钥清零
- **资源限制**：可配置的黑名单大小

## 错误处理

### 错误检查模式

```go
claims, err := processor.Parse(token)
if err != nil {
    switch {
    case errors.Is(err, jwt.ErrTokenExpired):
        // 令牌已过期
    case errors.Is(err, jwt.ErrTokenRevoked):
        // 令牌已被撤销
    case errors.Is(err, jwt.ErrInvalidToken):
        // 令牌格式错误或签名无效（解析路径还会在此哨兵下包装
        // ErrAlgorithmMismatch / ErrCritHeaderUnsupported / ErrClaimsArrayTooLarge）
    case errors.Is(err, jwt.ErrTokenNotValidYet):
        // 令牌 nbf 声明在未来
    case errors.Is(err, jwt.ErrTokenInvalidIssuer):
        // 令牌颁发者不匹配
    case errors.Is(err, jwt.ErrTokenInvalidAudience):
        // 令牌受众不匹配
    case errors.Is(err, jwt.ErrExpirationRequired):
        // 启用 RequireExpiration 但令牌缺少 exp 声明
    case errors.Is(err, jwt.ErrTokenTypeMismatch):
        // 刷新令牌被当作访问令牌使用（RejectRefreshAsAccess），或反之
    case errors.Is(err, jwt.ErrInvalidClaims):
        // 声明验证失败
    default:
        // 其他错误
    }
}
```

### 可用错误

| 错误 | 描述 |
|------|------|
| `ErrInvalidConfig` | 配置验证失败（包括 `SecretKey` 与 `SecretKeyBytes` 同时设置） |
| `ErrInvalidSecretKey` | 密钥缺失、过短或过弱——还包括密钥类型错误、ECDSA 曲线不匹配 |
| `ErrInvalidSigningMethod` | 不支持的签名方法 |
| `ErrInvalidToken` | 令牌格式错误或签名无效（解析路径的包装哨兵：`ErrAlgorithmMismatch`、`ErrCritHeaderUnsupported`、`ErrClaimsArrayTooLarge` 可经 `errors.Is` 命中） |
| `ErrClaimsArrayTooLarge` | 解码后的声明数组或 `Extra` map 超过 1000 元素解码上限（验签前 DoS 防护） |
| `ErrClaimsTooLarge` | 声明负载的 JSON 编码超过签名侧大小上限（解码后约 128 KiB）——不铸造令牌（Create/CreateRefresh/Refresh/RefreshInto） |
| `ErrEmptyToken` | 提供了空令牌字符串 |
| `ErrAlgorithmMismatch` | 令牌算法与配置方法不匹配 |
| `ErrCritHeaderUnsupported` | 令牌头部携带 `crit` 参数——一律拒绝；本库不实现任何 critical 扩展（RFC 7515 §4.1.11） |
| `ErrTokenRevoked` | 令牌存在于黑名单中 |
| `ErrTokenExpired` | 令牌已过期 |
| `ErrTokenNotValidYet` | 令牌 nbf 声明在未来 |
| `ErrTokenInvalidIssuer` | 令牌颁发者不匹配 |
| `ErrTokenInvalidSubject` | 令牌主体不匹配配置的主体（`ExpectedSubject`） |
| `ErrTokenInvalidAudience` | 令牌受众不匹配 |
| `ErrTokenInvalidIssuedAt` | 设置 `RejectFutureIat` 时令牌 `iat` 超前 `ClockSkew` 以上（默认关闭） |
| `ErrUnknownKeyID` | 令牌 `kid` 未命中 `VerificationKeys` 中的任何密钥（验证路径下包装在 `ErrInvalidToken` 内） |
| `ErrTokenMissingID` | 令牌缺少 jti 声明——轮换依赖它；设置 `RequireJTI` 后验证路径也会拒绝无 jti 的令牌（默认开启） |
| `ErrTokenTypeMismatch` | 刷新操作收到非刷新令牌；或 `RejectRefreshAsAccess`（默认开启）下刷新令牌被投递给 Parse/ParseInto；或 `StrictTokenTypes`（可选）下验证路径收到任何非精确 token_type 值 |
| `ErrRefreshRotationFailed` | 启用轮换但撤销旧刷新令牌失败 |
| `ErrBlacklistTTLCapped` | 令牌已加入黑名单，但其剩余有效期超过条目 TTL 上限（30 天）或没有 exp；条目已写入，条目过期后该令牌将重新变为可接受 |
| `ErrExpirationRequired` | 设置 `RequireExpiration` 但令牌缺少 exp（默认开启） |
| `ErrTypHeaderMismatch` | 设置 `RejectTypMismatch` 时，令牌 typ 头存在但不是 `JWT`（非字符串与空字符串 typ 视为存在；缺少 typ 头的令牌仍被接受）（默认开启） |
| `ErrInvalidClaims` | 声明验证失败 |
| `ErrRateLimitExceeded` | 超过速率限制（仅 Create/CreateRefresh/Refresh/RefreshInto——验证路径不会返回该错误） |
| `ErrBlacklistNotConfigured` | 黑名单未配置 |
| `ErrProcessorClosed` | 处理器已关闭 |
| `ErrProcessorNotInitialized` | Processor 为零值构造而未经 `New` 初始化 |
| `ErrStoreClosed` | 存储已关闭 |

### 结构化错误类型

对于需要编程访问错误详情的应用：

```go
// ValidationError - 字段级验证失败（来自声明深度验证）
var verr *jwt.ValidationError
if errors.As(err, &verr) {
    fmt.Println("字段:", verr.Field, "问题:", verr.Message)
}
```

## API 参考

### 创建处理器

```go
// 最简 — 从 DefaultConfig() 开始
cfg := jwt.DefaultConfig()
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~"
processor, err := jwt.New(cfg)
```

```go
// 完整配置 — 只覆盖需要的字段
cfg := jwt.DefaultConfig()
cfg.SecretKey = "Kx9#mP2$vL8@nQ5!wR7&tY3^uI6*oE4%aS1+dF0-gH9~" // 44 字节：满足 HS256（HS384/HS512 需 48/64）
cfg.Issuer = "my-app"
cfg.SigningMethod = jwt.SigningMethodHS256
processor, err := jwt.New(cfg)
```

### Processor 方法

| 方法 | 描述 |
|------|------|
| `Create(claims CustomClaims) (string, error)` | 创建访问令牌 |
| `Parse(token string) (Claims, error)` | 验证令牌并返回内置 Claims |
| `CreateRefresh(claims CustomClaims) (string, error)` | 创建刷新令牌 |
| `Refresh(refreshToken string) (string, error)` | 刷新访问令牌 |
| `ParseInto(token string, claims CustomClaims) (CustomClaims, error)` | 使用自定义声明类型验证 |
| `RefreshInto(refreshToken string, claims CustomClaims) (string, error)` | 使用自定义声明类型刷新 |
| `Revoke(token string) error` | 添加令牌到黑名单 |
| `IsRevoked(token string) (bool, error)` | 检查令牌是否已撤销 |
| `BlacklistStats() BlacklistStats` | 黑名单大小/容量/活跃撤销被逐出计数的快照（内置存储；未上报统计的自定义存储返回零值） |
| `ParseUnverified(token string, claims any) error` | 解析令牌但不验证签名——声明未经校验，仅用于检查/日志 |
| `Close() error` | 释放资源 |
| `IsClosed() bool` | 检查处理器是否已关闭 |

### CustomClaims 接口

```go
type CustomClaims interface {
    GetRegisteredClaims() *RegisteredClaims
    Validate() error
}
```

`*Claims` 自动实现 `CustomClaims` 接口。向接受 `CustomClaims` 的方法传参时使用 `&claims`。

### 可选接口

自定义声明类型可实现 `RateLimitKeyer`，在 `Subject` 为空时提供速率限制键：

```go
type RateLimitKeyer interface {
    RateLimitKey() string
}
```

内置 `*Claims` 无需实现该接口：其限流 key 依次取 Subject → UserID → Username，因此仅含 Username 的声明同样受限流约束。

### 可扩展接口

| 接口 | 用途 |
|------|------|
| `TokenManager` | 核心令牌操作（由 `*Processor` 实现） |
| `BlacklistStore` | 自定义黑名单存储后端（如 Redis） |
| `RateLimitProvider` | 自定义速率限制实现 |
| `ClockProvider` | 时间注入（测试时使用 `SystemClock` 或 `FixedClock`） |

#### 自定义黑名单存储示例

```go
// 为 Redis 或其他后端实现 BlacklistStore
type RedisStore struct {
    client *redis.Client
}

func (s *RedisStore) Add(tokenID string, expiresAt time.Time) error {
    return s.client.Set(context.Background(), "blacklist:"+tokenID, "1", time.Until(expiresAt)).Err()
}

func (s *RedisStore) Contains(tokenID string) (bool, error) {
    n, err := s.client.Exists(context.Background(), "blacklist:"+tokenID).Result()
    return n > 0, err
}

func (s *RedisStore) Close() error {
    return s.client.Close()
}

// 在配置中使用
cfg.Blacklist = jwt.BlacklistConfig{
    Store: &RedisStore{client: rdb},
}
```

## 辅助类型与函数

| 符号 | 描述 |
|------|------|
| `NumericDate` | JSON 数值日期（Unix 时间戳），用于 JWT 时间声明 |
| `NewNumericDate(t time.Time) NumericDate` | 从 time.Time 创建 NumericDate |

> **NumericDate 互操作说明**：解码只接受整数 Unix 时间戳——小数（`1.5`）、指数（`1e3`）与负数一律拒绝（fail-closed），尽管 RFC 7519 §2 技术上允许它们；使用此类时间戳的签发方所签令牌会被拒绝。编码写入 Unix 秒（亚秒精度被静默截断），仅在超出范围时（早于 1970、超过 9999 年）报错。
| `StringOrSlice` | 受众声明类型 — 符合 RFC 7519，接受字符串或数组 |
| `RateLimiter` | 内置令牌桶速率限制器（实现 `RateLimitProvider`） |
| `NewRateLimiter(maxRate int, window time.Duration) *RateLimiter` | 创建新的速率限制器 |
| `DefaultBlacklistConfig() BlacklistConfig` | 返回具有合理默认值的黑名单配置 |

```go
// NumericDate 用于 JWT 时间声明
expiresAt := jwt.NewNumericDate(time.Now().Add(time.Hour))

// StringOrSlice 用于受众声明
claims.Audience = jwt.StringOrSlice{"api-v1", "api-v2"}

// 独立速率限制器
rl := jwt.NewRateLimiter(100, time.Minute)
rl.Allow("user:123")  // true/false
rl.Close()

// 默认黑名单配置
blCfg := jwt.DefaultBlacklistConfig()
// MaxSize: 100000, CleanupInterval: 5 * time.Minute
```

## 详细文档

| 文档 | 内容 | 使用场景 |
|------|------|----------|
| [API 参考](docs/API.md) | 完整 API 文档 | 开发参考 |
| [安全指南](docs/SECURITY.md) | 安全特性说明 | 安全审计 |
| [性能指南](docs/PERFORMANCE.md) | 性能优化技巧 | 高并发场景 |
| [集成示例](docs/EXAMPLES.md) | 框架集成代码 | 项目集成 |
| [最佳实践](docs/BEST_PRACTICES.md) | 生产环境指南 | 部署 |
| [故障排除](docs/TROUBLESHOOTING.md) | 常见问题解决方案 | 问题诊断 |
| [并发指南](docs/CONCURRENCY.md) | 线程安全和模式 | 并发应用 |
| [黑名单指南](docs/BLACKLIST.md) | 撤销后端与 Redis 参考实现 | 生产撤销 |

## 许可证

MIT 许可证 - 详见 [LICENSE](LICENSE) 文件。
