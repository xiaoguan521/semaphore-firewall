# 防火墙集中管理控制台（fw-console）内网部署手册（单文件版）

只需按本文件从上到下执行即可，无需来回翻其他文档。

- **内网镜像**：`harbor.sjgjj.cn:10443/firewall/fw-console:latest`（Docker 拉取时不加 `https://` 前缀）
- **只需 1 个容器**：已内置后端、纯中文前端、`ansible-core 2.16.14`（兼容麒麟 V10 Python 3.7）、`openssh-client`、`sshpass` 和 SQLite，**不再需要 `semaphoreui/semaphore` 和数据库容器**。

---

## 一、同步镜像到内网 Harbor（如已推送可跳过）

在同时能访问 GHCR 和内网 Harbor 的机器上执行：

```bash
docker pull ghcr.io/xiaoguan521/fw-console:latest
docker tag ghcr.io/xiaoguan521/fw-console:latest harbor.sjgjj.cn:10443/firewall/fw-console:latest
docker push harbor.sjgjj.cn:10443/firewall/fw-console:latest
```

---

## 二、内网管理机一键部署

无需拷贝任何额外目录（`ansible-firewall/` 已内置在镜像中），直接复制下面整段命令到管理机执行即可完成 **拉镜像 → 生成 `.env` → 写 `compose.yaml` → 启动 → 健康检查**：

```bash
mkdir -p /opt/fw-console/data/fw-console && cd /opt/fw-console

# 1. 拉取内网 Harbor 镜像
docker pull harbor.sjgjj.cn:10443/firewall/fw-console:latest

# 2. 生成 .env（首次执行自动生成强密码与 32 字节加密密钥；已存在则不覆盖）
if [ ! -f .env ]; then
  ADMIN_PASS=$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 20)
  ENC_KEY=$(head -c32 /dev/urandom | base64)
  cat > .env <<EOF
SEMAPHORE_ADMIN=admin
SEMAPHORE_ADMIN_PASSWORD=${ADMIN_PASS}
SEMAPHORE_ACCESS_KEY_ENCRYPTION=${ENC_KEY}
EOF
  chmod 600 .env
  echo ">>> 已生成管理员密码: ${ADMIN_PASS}  （请妥善保存，也保存在 /opt/fw-console/.env）"
fi

# 3. 写入单容器 compose.yaml（host 网络，避免 Docker 网桥动态变网段导致 SSH 被拦）
cat > compose.yaml <<'EOF'
services:
  fw-console:
    image: harbor.sjgjj.cn:10443/firewall/fw-console:latest
    container_name: fw-console
    restart: unless-stopped
    network_mode: host
    # 默认只绑本机回环；对外请走 SSH 隧道或 HTTPS 反向代理，不要裸露 HTTP
    command: ["uvicorn", "app:app", "--host", "127.0.0.1", "--port", "3001"]
    healthcheck:
      test: ["CMD", "python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:3001/api/ping', timeout=3)"]
      interval: 30s
      timeout: 5s
      retries: 3
    volumes:
      - ./data/fw-console:/app/data
    environment:
      TZ: Asia/Shanghai
      SEMAPHORE_ADMIN: ${SEMAPHORE_ADMIN:-admin}
      SEMAPHORE_ADMIN_PASSWORD: ${SEMAPHORE_ADMIN_PASSWORD:?set SEMAPHORE_ADMIN_PASSWORD in .env}
      SEMAPHORE_ACCESS_KEY_ENCRYPTION: ${SEMAPHORE_ACCESS_KEY_ENCRYPTION:?set SEMAPHORE_ACCESS_KEY_ENCRYPTION in .env}
      FW_DATA_DIR: /app/data
      FW_ANSIBLE_DIR: /app/ansible-firewall
EOF

# 4. 启动并验证
docker compose up -d
sleep 2
curl -sS http://127.0.0.1:3001/api/ping && echo ""
```

看到 `{"ok":true}` 即部署成功。

---

## 三、访问控制台（二选一）

1. **临时验证（SSH 隧道，最简单）**：
   ```bash
   ssh -L 3001:127.0.0.1:3001 root@<内网管理机IP>
   ```
   本地浏览器打开 `http://127.0.0.1:3001`，用 `admin` 和 `/opt/fw-console/.env` 里的 `SEMAPHORE_ADMIN_PASSWORD` 登录。

2. **正式多人访问（HTTPS 反向代理）**：
   - Caddy 示例：
     ```caddyfile
     fw.sjgjj.cn {
         reverse_proxy 127.0.0.1:3001
     }
     ```
   - Nginx 示例：
     ```nginx
     location / {
         proxy_pass http://127.0.0.1:3001;
         proxy_set_header Host $host;
         proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
         proxy_set_header X-Forwarded-Proto $scheme;
     }
     ```

---

## 四、首次登录后的真机验证流程（按顺序，勿跳步）

1. **填写管理网段 `mgmt_net`**：进入 **「🌐 外部地址簿」** → 编辑 `mgmt_net`，填入 **管理机连被管服务器时的源 IP / 办公网段**（如 `10.x.x.x/32`）。不填对会导致下发后 SSH 失联并触发 180 秒自动回滚。
2. **导入测试机**：进入 **「🖥️ 服务器管理」**，先添加或 CSV 批量导入 1–2 台非生产测试机（推荐含 1 台麒麟 V10）。
   - **账号说明**：不需要必须用 `root`，**普通账号 + `sudo` 权限即可**（密码登录会自动复用登录密码提权；私钥登录推荐专用账号 `fwops` + `NOPASSWD:ALL`）。
3. **只读摸底**：点 **`摸底`**，确认 SSH、Python、`nft` 版本以及 **`firewalld` / `ufw` 状态**。
   - ⚠️ **麒麟 V10 注意**：若 `firewalld` 为 `active`，先用 `firewall-cmd --list-all` 记录现有放行端口，迁移到本控制台策略后再停用 `firewalld`（`systemctl disable --now firewalld`），避免双重 DROP 拦截。
4. **自探测互通关系**：导入一批机器后点 **`📡 自探测互通关系`**（只读 `ss` 活跃连接 + 常用端口 0.4s 轻量探测）→ 点 **`✨ 待确认连接`** → 勾选确认后 **「一键转为放行策略」** → 到 **「🗺️ 连通拓扑图」** 核对（支持分层聚合、拖拽、点击连线直达编辑、路径仿真）。
5. **只读检查（diff）**：点 **`检查(diff)`**，确认 `nft -c -f` 语法校验通过。
6. **单机下发 + 180s 回滚演练（上线门槛）**：
   - 确认测试机有 **VNC / 带外救援通道**；
   - 点单机 **`下发`**，验证新开 SSH 与业务端口通断；
   - **故意改错 `mgmt_net` 再下发一次，亲眼确认 180 秒自动回滚救回 SSH 并恢复配置文件**。
7. **开启自动采集与安全看板**：
   - 跑一次 **`🔎 全量审计`** 验证命中计数与 `fw_managed drop:` 拦截日志回填；
   - 在 **「📜 任务日志与定时」** 开启 **「定时自动采集拦截日志（只读审计）」**（默认每 15 分钟一次，自动去重）。
8. **开启生产门禁与分级权限**：
   - 在 **「📋 变更审批与快照」** 勾选 **`生产环境必须审批后下发`** 与 **`禁止自提自批`**；
   - 在 **「👥 权限与审计」** 按需创建 `operator` / `auditor` / `viewer` 账号并配置 `allowed_envs` 环境范围。

---

## 五、按需启停（平时下线，零攻击面模式）

防火墙策略下发成功后，规则已固化在各被管服务器的 `/etc/nftables.d/fw_managed.nft` 并由 `fw-managed.service` 开机自启，**控制台下线完全不影响现场防护**。

### 1. 策略确认无误后：安全下线控制台
1. 打开 **「📊 安全看板」** → 点 **「📦 安全下线检查 & 导出备份」**，确认没有运行中的任务并下载一份 `.db` 备份；
2. 单独妥善保管好 `/home/atwa/firewall/.env`（缺其中的加密密钥无法解密已存密码/私钥）；
3. 停止并移除控制台容器（数据保留在 `./data/fw-console`）：
   ```bash
   cd /home/atwa/firewall
   docker compose down
   ```

### 2. 以后需要再次调整防火墙时：恢复上线
```bash
cd /home/atwa/firewall
docker compose up -d
```
登录网页后，点 **「📊 安全看板」→「🔎 恢复上线只读巡检」**，确认各服务器当前实际规则状态无漂移，再进行增删规则与审批下发；调整完毕后重复第 1 步再次下线即可。

---

## 六、升级、备份与恢复

### 升级镜像
```bash
cd /opt/fw-console
docker compose pull && docker compose up -d
```

### 备份（务必同时备份 `.env`）
```bash
cd /opt/fw-console
tar -czf fw-console-backup-$(date +%F).tar.gz data/fw-console .env
```

### 恢复
新机器解压上述备份回 `/opt/fw-console`，保留 `compose.yaml`，执行 `docker compose up -d` 即可。

---

## 六、已知边界

- **只管宿主机入站（`input`）**：不碰 `forward` / `nat`，不破坏 Docker / K8s 网络；Docker `-p` 映射端口走 `FORWARD`，建议改为绑 `127.0.0.1` 或另行维护 `DOCKER-USER`。
- **SSH 指纹校验**：首次内网摸底后，建议固化 `known_hosts` 并在 **「变更审批与快照」** 中开启 **`SSH 指纹校验`**。
- **应急封 IP**：临时黑名单到期自动解封；强制纠偏（`reconcile`）会清空临时封禁集合，长期封禁请用访问策略的显式 `DENY`。
