
# VoQuic – Secure QUIC-Based Telephony System

VoQuic = Voice/SMS over QUIC

这是一个电信级身份不可伪造的电话与短信网络协议原型系统。  
目标很简单：
> 让诈骗电话彻底失效。

传统电话（SS7 / SIP / VoIP）最大弱点：  
所有来电身份（号码、昵称、归属地、运营商）都可以伪造。

VoQuic 完全解决这个问题。

---

## 🌍 核心特性

| 功能 | 描述 |
|------|------|
| 基于 QUIC 安全传输 | 无需 TLS TCP，无需 UDP 映射，穿透好，低延迟 |
| 双向证书认证 | 客户端必须提供合法证书才能接入 |
| 号码绑定在证书内 | 无法伪造 FromNumber |
| 显示名绑定证书 | 无法伪造来电称呼与身份 |
| 运营商签名体系 | 与 SIM 卡真实运营商身份一致 |
| 支持等级身份体系 | L0–L4：匿名、实名、企业、机构、政府 |
| 支持漫游 | 一个用户可同时在多运营商注册与活动 |
| 支持跨服务器互联 | 各地服务器自动路由转发 |
| 攻击演示环境 | Hacker 客户端尝试伪造元数据攻击 |

---

## 🧠 身份体系结构

VoQuic 通过证书扩展字段绑定真实身份：

字段 | 描述
------|------
VoqNumber | 绑定电话号码 (如 +8-810-12345678)
VoqDisplayName | 显示名
VoqOperator | 运营商标识
VoqLevel | 身份等级

这些字段写入 X.509 Extension，使用 ASN.1 DER 编码。

📌 客户端无法伪造这些字段，因为它们由运营商 CA 签名。

---

## 🔐 身份等级规则

等级 | 描述
-----|-----
L0 | 未实名
L1 | 个人实名认证
L2 | 企业认证
L3 | 机构认证
L4 | 政府部门

L4 电话拨出：必须可靠 = 再无诈骗可能。

---

## 📦 项目结构

```
VoQuic/
  internal/
    certs/          # X.509 扩展字段 & 证书管理
    proto/          # VoQuic 二进制信令层
    server/         # QUIC 服务端
    client/         # QUIC 客户端
  cmd/
    gen_certs/      # 证书生成器
    server/         # 多运营商服务器模拟
    client/         # 用户客户端
    hacker/         # 元数据伪造攻击工具
  ca/               # 运营商 CA 与用户证书
```

---

## 🏗️ 安装

依赖：

- Go 1.22+
- quic-go v0.58+

克隆：

```
git clone https://github.com/yourrepo/VoQuic
cd VoQuic
```

---

## 🔧 第一步：生成证书

运行：

```
go run cmd/gen_certs/main.go
```

选择：

```
模式：1 生成运营商
输入运营商 ID：US
生成服务器证书：yes
生成用户证书数量：2
```

目录结构自动生成：

```
ca/us/
  ca.pem
  ca.key
  server.pem
  server.key
  client/
    us_1/client.pem
    us_1/client.key
    us_2/client.pem
    us_2/client.key
```

---

## 🌐 第二步：启动运营商服务器

```
go run cmd/server/main.go
```

选择：

```
运营商：US
端口：4433
```

---

## 📱 第三步：启动用户客户端

```
go run cmd/client/main.go
```

选择：

```
运营商：US
用户：us_1
```

即可发送短信 / 发起通话信令。

---

## 🛰️ 多服务器联通测试

启动多个终端：

### Terminal 1:

```
go run cmd/server/main.go
US server @ :4433
```

### Terminal 2:

```
go run cmd/server/main.go
FR server @ :4434
```

### Terminal 3:

启动 FR 用户客户端 → 给 US 用户发送短信
```
go run cmd/client/main.go
```

### Terminal 4:

启动 US 用户客户端 → 收到短信

📌 身份会显示完整真实元数据：

```
From: +8-810-77777777 (FR user)
Level: L1
Operator: FR
```

---

## 💣 Hacker 伪造攻击测试

运行：

```
go run cmd/hacker/main.go
```

尝试输入伪造：

- FromNumber
- FromName
- FromOperator
- Level

服务端会自动覆盖成证书值：

```
Fake: +8-810-00000000 (CIA)
Real: +8-810-11111111 (US user)
```

诈骗彻底失败。

---

## 📡 漫游测试

步骤：

1. US 服务器启动
2. FR 服务器启动
3. FR 用户客户端登录 US server

```
choose operator = FR
server = 127.0.0.1:4433 (US server)
```

会输出：

```
New roaming registration:
+8-810-77777777 @ US
```

同理，US → FR 测试完全成立。

---

## 📌 为什么无法伪造？

因为：

- FromNumber 在证书中
- 证书由 CA 签名
- QUIC 基于 TLS
- FromNumber 不接受客户端输入
- Server 始终覆盖字段

诈骗手段全部失效。

---

## 🧩 未来扩展方向

| 方向 | 描述 |
|------|------|
| 实时音视频流 | RTP 替换 / QUIC Datagrams |
| 号码分配系统 | 可验证运营商分段 |
| 反垃圾短信模型 | 机器学习评估情绪与语义 |
| 全球互联 | 与 VoIP / SS7 网关互通 |
| SIM/eSIM 支持 | 写入证书身份 |

---

## 🏁 结语

VoQuic 是一个现实世界可落地的安全电话协议原型。

区别于传统电话：
> 身份不可伪造，比来电显示更根本。  
> 骗子永远不可能冒充政府、企业、好友。

欢迎测试、讨论、改进。  
未来可能彻底替代 SS7 + SIP。

```
作者：Dark Magician
开源协议：Mozilla Public License Version 2.0
```
