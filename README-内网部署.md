# 防火墙集中管理控制台（fw-console）内网离线部署与验证手册

本手册面向内网/信创（银河麒麟 V10 ARM64 / x86_64）现场部署与实测，包含离线打包、安全配置、HTTPS 反代、分阶段验证清单及备份恢复。

---

## 1. 当前镜像信息与目录结构

需要拷贝到内网管理机的文件：

```text
semaphore-firewall/
├── compose.fw-console.yaml      ← 控制台单容器编排（内置 ansible-core 2.16.14，兼容麒麟 Python 3.7）
├── .env.example                 ← 环境变量模板（内网复制为 .env）
├── ansible-firewall/            ← 防火墙 Playbook 与 nftables 角色（挂载只读）
├── fw-console/                  ← 控制台源码与 Dockerfile（内网可离线重新 build）
├── servers-3envs-45hosts.csv    ← 3 环境 × 15 台示例导入模板
└── README-内网部署.md            ← 本手册
```

---

## 2. 导出离线镜像包（在有网机器上执行）

> **注意 CPU 架构匹配**：导出前先确认内网管理机是 `x86_64 (amd64)` 还是 `aarch64 (arm64)`（在管理机上跑 `uname -m`）。

项目已提供一键打包脚本 [export-offline.sh](file:///Users/youyou/Downloads/semaphore-firewall/fw-console/export-offline.sh)：

```bash
# 与本机架构一致（例如 Mac M 系列 → 华为云/飞腾/鲲鹏 ARM64 管理机）
chmod +x fw-console/export-offline.sh
./fw-console/export-offline.sh

# 若内网管理机是 x86_64（amd64），交叉构建并导出
./fw-console/export-offline.sh linux/amd64
```

脚本会在 `dist/` 目录生成离线压缩包 `fw-console-offline-<arch>.tar.gz`（包含镜像 tar、`compose.fw-console.yaml`、`.env.example`、`ansible-firewall/` 和本手册）。

---

## 3. 内网管理机启动步骤

将离线包拷贝到内网管理机（如 `/opt/fw-console`）：

```bash
mkdir -p /opt/fw-console && cd /opt/fw-console
tar -xzf fw-console-offline-*.tar.gz

# 1. 导入镜像
docker load -i fw-console.tar

# 2. 生成并配置 .env（切勿提交 Git）
cp .env.example .env
head -c32 /dev/urandom | base64   # 复制输出填入 SEMAPHORE_ACCESS_KEY_ENCRYPTION
vi .env                           # 设置强密码 SEMAPHORE_ADMIN_PASSWORD 和上面生成的密钥
chmod 600 .env

# 3. 启动（只绑本机 127.0.0.1:3001，默认不裸露公网）
mkdir -p data/fw-console
docker compose -f compose.fw-console.yaml up -d

# 4. 检查运行状态
docker logs --tail=30 fw-console
curl -sS http://127.0.0.1:3001/api/ping   # 期望返回 {"ok":true}
```

> 若管理机端口 `3001` 已被占用，修改 `compose.fw-console.yaml` 中的 `"127.0.0.1:3001:8080"` 即可。

---

## 4. 对外安全访问（二选一，勿裸露 HTTP）

### 方式 A：SSH 隧道（临时验证推荐）
```bash
ssh -L 3001:127.0.0.1:3001 root@<内网管理机IP>
# 然后本地浏览器访问 http://127.0.0.1:3001
```

### 方式 B：Nginx / Caddy HTTPS 反向代理（正式多人使用推荐）
Caddy 示例：
```caddyfile
fw.example.internal {
    reverse_proxy 127.0.0.1:3001
}
```
Nginx 示例（关键片段）：
```nginx
location / {
    proxy_pass http://127.0.0.1:3001;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

---

## 5. 内网真机验证顺序（上线门槛，勿跳步）

登录控制台后，严格按以下顺序操作：

1. **填好 `mgmt_net` 管理网段**（**「🌐 外部地址簿」**）：
   - 必须包含 **管理机连各被管服务器时的源 IP / 办公网段**，否则下发后 SSH 会失联并触发 180 秒自动回滚。
2. **导入 1–2 台非生产测试机**（**「🖥️ 服务器管理」**）：
   - 建议先测 1 台 **银河麒麟 V10（ARM64 / `nftables v0.9.6`）**。
3. **只读摸底**：
   - 点 **`摸底`**，确认 SSH 连通、Python 3.7 可执行、`nft` 版本及 **`firewalld` / `ufw` 状态**。
   - ⚠️ **如果目标机 `firewalld` 是 `active`**：先执行 `firewall-cmd --list-all` 记录现有放行端口，确认迁移到本控制台策略后，再在测试机停用 `firewalld`（`systemctl disable --now firewalld`），避免双重 DROP 拦截。
4. **自探测互通关系**（推荐）：
   - 导入一批机器后点 **`📡 自探测互通关系`**（只读 `ss` 活跃连接 + 常用端口 0.4s 轻量探测）。
   - 点 **`✨ 待确认连接`**，核对后勾选 **「一键转为放行策略」**，切到 **「🗺️ 连通拓扑图」** 用 **按业务层聚合 / 路径仿真 / 点击连线** 检查。
5. **只读检查（diff）**：
   - 点 **`检查(diff)`**，确认 `nft -c -f` 语法校验通过（重点确认麒麟 V10 `nft v0.9.6` 对 `counter accept` / `counter drop` 无报错）。
6. **单机下发 + 回滚救 SSH 演练（最关键）**：
   - 确认该测试机有 **VNC / 带外控制台救援通道**；
   - 点单机 **`下发`**，验新开 SSH、业务端口通断；
   - **故意改错 `mgmt_net` 再下发一次，亲眼确认 180 秒自动回滚救回 SSH 并恢复配置文件**。
7. **审计与安全看板闭环**：
   - 跑一次 **`🔎 全量审计`**，确认策略命中计数（`counter packets`）与 `fw_managed drop:` 拦截日志正常回填看板。
8. **开启生产门禁**（**「📋 变更审批与快照」**）：
   - 正式多人使用前勾选：**`生产环境必须审批后下发`**、**`禁止自提自批`**；
   - 按需在 **「👥 权限与审计」** 创建 `operator` / `auditor` / `viewer` 分级账号并限制 `allowed_envs`。

---

## 6. 备份与恢复

必须同时备份以下 **两处**（缺 `.env` 中的加密密钥会导致已存服务器密码/私钥无法解密）：

```bash
tar -czf fw-console-backup-$(date +%F).tar.gz data/fw-console .env
```

恢复时原样解压回 `/opt/fw-console`，执行：

```bash
docker compose -f compose.fw-console.yaml up -d
```

---

## 7. 已知边界提醒

- **只管宿主机入站（`input`）**：不碰 `forward`/`nat`；Docker `-p` 映射端口走 `FORWARD`，入站规则管不住（推荐容器只绑 `127.0.0.1` 或另配 `DOCKER-USER`）。
- **SSH 凭据建议**：试点可用账号密码，正式生产建议切为专用运维账号 `fwops` + 专用 SSH 私钥，并在固化 `known_hosts` 后开启 **SSH 指纹校验**。
- **应急封 IP**：加入 nftables 临时黑名单集合，到期自动解除；下次全量强制重载（`reconcile`）会清掉临时封禁，长期封禁请写进访问策略的显式 `DENY`。
