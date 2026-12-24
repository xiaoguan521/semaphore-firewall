# 防火墙集中管理控制台（fw-console）内网部署手册（现场部署人员）

> **适用对象**：现场部署人员（负责镜像同步、容器部署启动、访问入口、按需启停、升级与备份恢复）。
> **部署完成后**：将控制台访问地址与管理员密码移交给交付人员，页面配置与策略下发请按 [README-使用手册.md](./README-使用手册.md) 执行。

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

> **双架构提示**：普通 `docker pull/tag/push` 只同步执行机当前架构（如仅 `amd64`）。若内网同时存在 x86 和 ARM（如麒麟 V10）服务器，请改用 `skopeo copy --all` 或 `docker buildx imagetools create` 同步多架构 manifest。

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
sleep 3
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
   - 启用 HTTPS 反代后，建议在 `compose.yaml` 的 `environment:` 中增加 `FW_COOKIE_SECURE: "true"`（仅 HTTPS 传输登录 Cookie）。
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

## 四、部署完成移交清单

1. 确认 `curl -sS http://127.0.0.1:3001/api/ping` 返回 `{"ok":true}`。
2. 确认浏览器可通过 SSH 隧道或 HTTPS 反向代理打开登录页并成功登录。
3. 将以下信息安全移交给交付人员：
   - 控制台访问方式（已配反代则提供 HTTPS 域名；未配反代则提供 SSH 隧道命令 `ssh -L 3001:127.0.0.1:3001 root@<内网管理机IP>`，访问 `http://127.0.0.1:3001`）；
   - 管理员账号与初始密码（位于 `/opt/fw-console/.env` 的 `SEMAPHORE_ADMIN_PASSWORD`）；
   - [README-使用手册.md](./README-使用手册.md)（交付人员按此完成地址簿、主机录入、探测、策略编写与分批下发）。
4. 从 **故障排查 → 下载离线工具包** 保存 `fw-troubleshoot.zip`，与凭据、数据库分开交付。解压后保留整个目录。即使控制台离线，仍可查看 `SKILL.md`、`references` 和运行只读脚本。

### 控制台无法登录时取得工具包

已有新版容器的管理机可用 `docker cp fw-console:/app/.agents/skills/fw-troubleshoot ./` 取出文件，容器名以实际部署为准。在空目录操作，避免覆盖已有文件。管理端具备源码时也可在仓库根目录运行 `python3 fw-console/troubleshoot.py`，生成 `dist/fw-troubleshoot.zip`。用 `fw-console/export-offline.sh` 导出且打包机装有 Python 3 时，离线交付包会附带该 ZIP。

在实际管理机进入解压出的 `fw-troubleshoot` 目录，运行 `bash scripts/diagnose-console.sh`。它检查本机容器状态和回环地址的健康接口，默认端口 3001，可用 `--port` 指定。脚本依赖 Bash 和 Python 3.6+ 标准库。没有 Python 时，可直接按 `references/console.md` 核对部署文件、容器和日志。请勿把原始日志或密钥发给他人。

迁移后若主机凭据无法解密，请密钥保管人核对原数据卷和原密钥。恢复环境变量后，单纯 [重启 Compose 服务](https://docs.docker.com/reference/cli/docker/compose/restart/) 不会更新容器环境。先备份，经授权后按原部署文件重新创建对应服务并保留原数据卷。

---

## 五、按需启停（平时下线，零攻击面模式）

防火墙策略下发成功后，规则已固化在各被管服务器的 `/etc/nftables.d/fw_managed.nft` 并由 `fw-managed.service` 开机自启，**控制台下线完全不影响现场防护**。

### 1. 策略确认无误后：安全下线控制台
1. 交付人员在网页端 **「📊 安全看板」** → 点 **「📦 安全下线检查 & 导出备份」**，确认没有运行中的任务并下载一份 `.db` 备份；
2. 单独妥善保管好 `/opt/fw-console/.env`（缺其中的加密密钥无法解密已存密码/私钥）；
3. 停止并移除控制台容器（数据保留在 `./data/fw-console`）：
   ```bash
   cd /opt/fw-console
   docker compose down
   ```

### 2. 以后需要再次调整防火墙时：恢复上线
```bash
cd /opt/fw-console
docker compose up -d
```
登录网页后，点 **「📊 安全看板」→「🔎 恢复上线只读巡检」**，确认各服务器当前实际规则状态无漂移，再进行增删规则与审批下发；调整完毕后重复第 1 步再次下线即可。

---

## 六、升级、备份与恢复

### 升级镜像

先确认没有运行中的任务，备份数据库和原 `.env`，保留原来的 `./data/fw-console` 挂载路径和加密密钥。只更新控制台镜像不会撤销各主机上已加载的规则，本次增加策略验证也无需重新下发。升级后核对定时纠偏设置、主机同步状态和检查差异。已有定时任务仍按原设置运行。

旧记录缺少完整下发前后明细时，可从 **策略验证 → 环境验证** 开始验收。控制台会在数据库里记录今后的下发差异，不会为补齐历史而自动下发。参见[验证方式与结果判定](./README-使用手册.md#下发后验证多台主机之间的访问策略)。

需要再次下发时，配置未变、表存在且未强制重载的主机会跳过加载。配置变化或强制重载时，项目会刷新 `inet fw_managed` 内的规则，同名表中的手工规则可能被覆盖。现场的其他防火墙仍可能影响网络通断。先检查管理入口和差异，从一台主机开始验证。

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

## 七、已知边界与运行机制

- **默认隔离模式（`policy accept`）**：默认全部互通，通过预置且可开关/编辑的跨环境 `DENY` 规则实现 `prod`/`qa`/`test` 隔离，`infra`（Harbor/Jenkins/GitLab）天然与各环境互通；如需白名单模式可在「访问策略」顶部切换为 `policy drop`。
- **入站 + 转发显式隔离（兼容 Docker/K8s）**：`input` 链管宿主机入站；`forward` 链固定 `policy accept`，仅同步应急黑名单与显式 `DENY`（及其前置例外 `ALLOW`），既不破坏 Docker/K8s/CNI 正常转发，又能让跨环境 `DENY` 一并拦住 Docker `-p` 映射端口与 K8s NodePort。
- **`mgmt_net` 安全护栏与校验**：`mgmt_net` 自动放行被管主机的真实 SSH 端口（控制台 `3001` 及其他管理/业务端口需在「访问策略」中单独放行）；保存 `mgmt_net` 时前置校验合法 CIDR，**禁止为空或填写 `0.0.0.0/0` / `::/0`**（纯内网可填管理机 `/32` 或 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16` 等私网段）。
- **审批门禁与 RBAC 权限**：开启「生产环境强制审批」后，普通运维（`operator`）向 `prod` 下发须提交变更单（提交时自动冻结配置快照，审批后若草稿被改将拒绝下发以防漂移）；**超级管理员（`admin`）不受审批门禁限制，可直接执行下发/纠偏**。受限环境的 `operator` 仅可操作授权环境的主机与策略。
- **并发调度与应急插队**：重型写操作（`apply` / `reconcile` / `remove`）按目标主机粒度加锁；只读任务（摸底/检查/审计/探测）与应急封 IP（`block_ip`）不会被长耗时全量下发阻塞。
- **SSH 指纹校验**：首次内网摸底后，建议固化 `known_hosts` 并在 **「变更审批与快照」** 中开启 **`SSH 指纹校验`**。
- **应急封 IP** 到期自动解除。`apply` 和 `reconcile` 重载原表时保留临时集合。删表重建或主机重启后，请在主机上核对封禁。长期封禁请用访问策略的显式 `DENY`。
- **密钥与自动清理**：请务必妥善备份 `.env` 中的 `SEMAPHORE_ACCESS_KEY_ENCRYPTION`（密钥丢失或变更将无法解密已存主机凭据）；控制台启动及每日凌晨会自动清理 30 天前日志、保留最近 300 条任务，并回收异常残留的 `/tmp/fw-run-*` 临时目录。
