# 防火墙集中管理控制台（fw-console）使用手册

本手册面向首次接触本系统的运维人员，按章节顺序执行即可完成部署、配置、验证与日常运维。

---

## 一、部署与启动控制台

- **镜像地址**：`harbor.sjgjj.cn:10443/firewall/fw-console:latest`（支持 `linux/amd64` 与 `linux/arm64` 双架构，已内置全部 Playbook、前端与 `ansible-core 2.16.14`，无需额外挂载剧本目录）。
- **网络要求**：使用 `host` 网络模式，确保容器访问宿主机 SSH 时源 IP 与宿主机一致，避免 Docker 网桥动态分配网段导致连接中断。

### 1. 生成 `.env` 配置文件（两种启动方式共用）

```bash
mkdir -p /opt/fw-console/data/fw-console && cd /opt/fw-console

if [ ! -f .env ]; then
  ADMIN_PASS=$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 20)
  ENC_KEY=$(head -c32 /dev/urandom | base64)
  cat > .env <<EOF
SEMAPHORE_ADMIN=admin
SEMAPHORE_ADMIN_PASSWORD=${ADMIN_PASS}
SEMAPHORE_ACCESS_KEY_ENCRYPTION=${ENC_KEY}
EOF
  chmod 600 .env
  echo "管理员账号: admin"
  echo "管理员密码: ${ADMIN_PASS}（同时保存在 /opt/fw-console/.env）"
fi
```

- `SEMAPHORE_ADMIN` / `SEMAPHORE_ADMIN_PASSWORD`：网页控制台登录账号与初始密码。
- `SEMAPHORE_ACCESS_KEY_ENCRYPTION`：用于加密数据库中的服务器 SSH 密码与私钥（Fernet / AES-128-CBC + HMAC-SHA256）。**设定后请勿更换**，否则已存凭据无法解密。

### 2. 启动方式 A：Docker Compose 启动（推荐）

```bash
cd /opt/fw-console

cat > compose.yaml <<'EOF'
services:
  fw-console:
    image: harbor.sjgjj.cn:10443/firewall/fw-console:latest
    container_name: fw-console
    restart: unless-stopped
    network_mode: host
    # 临时内网访问监听 0.0.0.0:3001；正式长期运行建议前置 HTTPS 反代并改为 127.0.0.1
    command: ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "3001"]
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

docker compose pull && docker compose up -d
```

### 3. 启动方式 B：Docker 独立启动（`docker run`）

```bash
cd /opt/fw-console
docker pull harbor.sjgjj.cn:10443/firewall/fw-console:latest

docker run -d \
  --name fw-console \
  --restart unless-stopped \
  --network host \
  --env-file /opt/fw-console/.env \
  -e TZ=Asia/Shanghai \
  -e FW_DATA_DIR=/app/data \
  -e FW_ANSIBLE_DIR=/app/ansible-firewall \
  -v /opt/fw-console/data/fw-console:/app/data \
  --health-cmd="python3 -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:3001/api/ping', timeout=3)\"" \
  --health-interval=30s \
  --health-timeout=5s \
  --health-retries=3 \
  harbor.sjgjj.cn:10443/firewall/fw-console:latest \
  uvicorn app:app --host 0.0.0.0 --port 3001
```

### 4. 验证启动成功

```bash
docker ps --filter name=fw-console
curl -sS http://127.0.0.1:3001/api/ping && echo ""
```

状态显示 `healthy` 且返回 `{"ok":true}` 后，浏览器访问 `http://<管理机IP>:3001` 登录。

---

## 二、录入前准备

1. **账号权限**：被管服务器可使用 `root` 或具备 `sudo` 权限的普通账号（推荐专用运维账号 `fwops` + SSH 私钥 + 免密 `sudo`）。密码登录模式下，后台自动将登录密码用于 `sudo` 提权。
2. **主机命名规范**：主机名仅使用英文字母、数字、短横线、下划线或点（例如 `nw-master1`、`code-scan`）；中文名称填写在「备注」字段。
3. **确认真实 SSH 端口**：在目标机执行 `ss -tlnp | grep sshd`，非 `22` 端口（如 `2222`）需按实际录入。
4. **确认网络与现有防火墙**：
   - 在管理机执行 `nc -vz -w 3 <目标IP> <SSH端口>` 确认底层网络可达。
   - 在目标机执行 `systemctl is-active firewalld ufw nftables`。若 `firewalld` 或 `ufw` 为 `active`（如麒麟 V10 默认开启 `firewalld`），先执行 `firewall-cmd --list-all`（或 `ufw status`）导出已有放行规则，迁入本控制台后再停用原服务，避免双重拦截。

---

## 三、标准配置流程

### 第 1 步：导入服务器

进入 **「🖥️ 服务器管理」**：
- **单台添加**：点击 **「+ 添加服务器」**，填写主机名、IP、真实 SSH 端口、用户名、密码或私钥、所属环境（`prod` / `qa` / `test` / `infra`）、业务标签与备注。
- **批量导入**：点击 **「📥 批量导入」**，下载 CSV 模板填写后上传（若浏览器下载插件拦截，按住 `Delete` 键再点击下载）。列顺序如下：
  ```text
  主机名,IP地址,SSH端口,用户名,认证方式(password/ssh_key),密码或私钥,所属环境,业务标签(分号分隔),备注
  ```

### 第 2 步：配置外部地址簿（必做）

进入 **「🌐 外部地址簿」**，编辑并替换所有示例网段：

1. **`mgmt_net`（管理入口网段，必改）**
   - 删除示例 `203.0.113.0/24`。
   - 填入允许 SSH 登录的全部来源 IP/网段：**控制台管理机 IP + 运维办公电脑 / 跳板机 / Jenkins IP**。
   - 内网试点可使用弹窗快捷按钮填入 `10.0.0.0/8` 或 `192.168.0.0/16`，正式上线前按最小权限收紧。
2. **`pod_cidr` 与 `service_cidr`（存在 K8s 集群时必改）**
   - 在每个 K8s 集群的 master 节点查询实际网段：
     ```bash
     # 查询 Service CIDR
     kubectl cluster-info dump | grep -m1 service-cluster-ip-range
     # 查询各节点 Pod CIDR
     kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.podCIDR}{"\n"}{end}'
     ```
   - 将查询到的真实网段填入 `pod_cidr` 与 `service_cidr`（多个集群用多行分别填写）。

### 第 3 步：批量摸底与网络关系探测

进入 **「🖥️ 服务器管理」**：
1. 勾选目标主机（不勾选则作用于当前环境筛选范围或全部主机），点击 **「🔍 摸底」**（10 台并发）。
   - 全部显示绿色 **`在线正常`** 后继续；若失败，直接查看 **「📜 任务日志与定时」** 中的「结果摘要 / 原因」列处理。
2. 点击 **「📡 探测」**（只读采集 `ss` 活跃连接 + 自定义常用端口 0.4s TCP 探测，10 台并发）。
3. 点击 **「✨ 待确认连接」**：
   - 顶部可维护探测端口列表（默认 15 个常用端口已高亮选中，支持点击切换达梦 `5236`、金仓 `54321`、Oracle `1521`、Nacos `8848`、MongoDB `27017`、Prometheus `9090`、Grafana `3000`），修改保存后对下次探测生效。
   - 勾选确认后的连接，点击 **「一键转为放行策略」**。

### 第 4 步：配置访问策略

进入 **「🔀 访问策略」**，表格从上到下按首条匹配执行：
- **`#0`（内置 `ALLOW`）**：`mgmt_net` → 全部主机 SSH 端口（永远最前）。
- **`#10, #20...`（自定义策略）**：支持 `ALLOW` / `DENY`、上下调序、启停与编辑。
- **`#9999`（内置 `ALLOW`）**：在 **「🏢 环境与隔离域」** 中开启「同环境默认互通」的环境。
- **`#END`（兜底 `DROP`）**：未命中上方任何规则的宿主机入站流量一律拒绝并限速记日志，不同环境默认相互隔离。

> 防火墙仅管理宿主机入站（`input`），不限制出站（`output`），已建立连接的回包由内核自动放行。单一发起方场景选 **「单向访问」**；双方互相主动建连场景选 **「双向互访」**。

#### A. 公共基础服务标准策略（`infra` 环境）

| 策略名称 | 动作 | 方向 | 源 | 目标 | 协议 / 端口 | 说明 |
|---|---|---|---|---|---|---|
| 业务环境拉取 Harbor | ALLOW | 单向 | 环境 `prod,qa,test` | 标签 `harbor`（或具体主机） | TCP `80, 443` | 按实际 Harbor 端口填写 |
| Jenkins 发布至各环境 | ALLOW | 单向 | 标签 `jenkins`（或具体主机） | 环境 `prod,qa,test` | TCP `22`（或 `2222`） | 若还需访问 K8s NodePort，另加对应端口 |
| 开发/CI 访问 GitLab | ALLOW | 单向 | 所需主机或环境（如 `infra-jenkins,qa,test`） | 标签 `gitlab` | TCP `22, 443` | 仅放行需要拉代码的来源 |
| 监控抓取指标 | ALLOW | 单向 | 监控主机/标签 `monitor` | 被监控环境或标签 | TCP `9100`（按实际采集端口） | 禁止被监控机反向连监控 |
| 控制台管理机自身端口 | ALLOW | 单向 | `外部地址簿: mgmt_net` | 运行 `fw-console` 的宿主机 | TCP `3001` | 若管理机也跑其他服务，一并列出 |

#### B. Kubernetes 集群标准策略（有 K8s 必配）

> 仅在外部地址簿填入 `pod_cidr`/`service_cidr` 不会自动放行，必须在此处创建策略：

| 策略名称 | 动作 | 方向 | 源 | 目标 | 协议 / 端口 | 仅同环境 |
|---|---|---|---|---|---|---|
| K8s 虚拟网段访问节点 | ALLOW | 单向 | 外部地址簿 `pod_cidr,service_cidr` | 全部 K8s 节点 | ANY（全部） | 否 |
| K8s 节点间控制面互通 | ALLOW | 双向 | 某套 K8s 全部节点（按主机或标签） | 同一套 K8s 全部节点 | TCP `6443, 2379, 2380, 10250, 10256-10259` | 是 |
| K8s 节点间 CNI 隧道 | ALLOW | 双向 | 某套 K8s 全部节点 | 同一套 K8s 全部节点 | 见下表 | 是 |
| 外部/网关访问 apiserver | ALLOW | 单向 | `外部地址簿: mgmt_net` 或指定跳板/Jenkins | K8s master 节点 | TCP `6443` | 否 |
| 外部访问 NodePort/Ingress | ALLOW | 单向 | 实际访问源 | 对应节点 | 实际端口（如 `80, 443, 30000-32767` 或具体端口） | 否 |

**常见 CNI 节点间端口对照**：

| CNI | 协议 / 端口 |
|---|---|
| Flannel（VXLAN） | UDP `8472` |
| Calico（BGP） | TCP `179` |
| Calico（VXLAN） | UDP `4789` |
| Cilium | UDP `8472`（VXLAN）或 UDP `6081`（Geneve），健康检查 TCP `4240` |

#### C. 常规业务分层标准策略（按需裁剪）

| 策略名称 | 动作 | 方向 | 源 | 目标 | 协议 / 端口 | 仅同环境 |
|---|---|---|---|---|---|---|
| 外部访问入口网关 | ALLOW | 单向 | `any` 或业务来源网段 | 标签 `nginx` | TCP `80, 443` | 否 |
| 网关转发至前端 | ALLOW | 单向 | 标签 `nginx` | 标签 `web` | TCP `80, 8080` | 是 |
| 前端调用后端 | ALLOW | 单向 | 标签 `web` | 标签 `app` | TCP `8080, 8443` | 是 |
| 后端访问数据库 | ALLOW | 单向 | 标签 `app` | 标签 `db` | TCP `3306, 5432, 5236, 54321`（按实际） | 是 |
| 后端访问 Redis / MQ | ALLOW | 单向 | 标签 `app` | 标签 `redis` / `mq` | TCP `6379` / `5672, 9092` | 是 |
| 数据库主从复制 | ALLOW | 双向 | 主库主机 | 从库主机 | TCP `3306` / `5432` | 是 |

#### D. 显式拒绝策略（可选）
如需绝对阻断某来源或两个环境并记录命中次数，创建 **`DENY`** 策略并将优先级设为较小数（如 `10`），确保排在相关 `ALLOW` 规则之前。

### 第 5 步：策略体检与拓扑核对

1. 在 **「🔀 访问策略」** 点击 **「🧪 冲突与冗余检测」**，处理报告中的冲突、重复、遮蔽与孤儿策略。
2. 在 **「🖥️ 服务器管理」** 点击待下发主机行的 **「生效规则」**，逐条核对解析后的具体 IP 与端口。
3. 在 **「🗺️ 连通拓扑图」** 中：
   - 节点较多时切换 **「按业务层聚合」**；
   - 点击任意连线在右下角悬浮面板查看并编辑生效策略；
   - 使用顶部 **「🔎 路径仿真」** 验证关键业务连通（绿线 `ALLOW`）与隔离路径（红线 `DENY` / `DEFAULT_DROP`）。

### 第 6 步：只读检查与分批下发

1. **只读检查**：勾选目标主机或选择环境筛选后点击 **「📋 检查」**，确认 `nft -c -f` 语法校验通过且 diff 符合预期。
2. **分批下发顺序**（严禁首次直接全量下发）：
   1. 1 台非 K8s、非管理机的测试机 → 验证 SSH 及业务端口正常。
   2. `test` 环境。
   3. `qa` 环境（含 K8s 时，先单独下发 1 台 worker，确认 `kubectl get nodes`、`kubectl get pods -A`、`kubectl exec/logs` 正常后再发其余节点）。
   4. `infra` 环境（Harbor / Jenkins / GitLab）。
   5. `prod` 环境（含 K8s 时同样先发 1 台 worker 灰度）。
   6. 运行 `fw-console` 的宿主机放最后下发，验证浏览器仍可访问 `3001`。
3. **执行说明**：下发固定为 `serial: 1`（串行、单台失败即停），内置 180 秒自动回滚定时器（新建 SSH 验证通过后自动取消）。任务启动时会把当前配置快照至独立临时目录，下发期间修改页面草稿不会影响当前任务，需下次重新下发才生效。

---

## 四、停止任务与回滚

### 1. 停止运行中的任务
- **网页端**：在日志抽屉右上角或 **「📜 任务日志与定时」** 表格行内点击 **「⏹️ 停止任务」**。
- **命令行**：
  ```bash
  docker exec fw-console pkill -TERM -f ansible-playbook
  # 或重启容器
  docker compose restart fw-console
  ```

### 2. 回滚目标服务器规则
- **刚加载后 SSH 断开（3 分钟内）**：等待目标机 `fw-rollback.timer`（180 秒）自动恢复旧规则（首次下发自动删表）。
- **手动回退至上一版**：
  ```bash
  cp /etc/nftables.d/fw_managed.nft.bak /etc/nftables.d/fw_managed.nft && nft -f /etc/nftables.d/fw_managed.nft
  ```
- **彻底移除本程序规则（恢复入站全放行，不影响原 `firewalld`/`iptables`/Docker/K8s）**：
  ```bash
  systemctl disable --now fw-managed fw-rollback.timer 2>/dev/null; nft delete table inet fw_managed 2>/dev/null; rm -f /etc/nftables.d/fw_managed.nft /etc/nftables.d/fw_managed.nft.bak
  ```
- **从跳板机批量移除**：
  ```bash
  for ip in 192.168.8.3 192.168.8.4 192.168.8.5; do
    ssh -o ConnectTimeout=3 root@$ip "systemctl disable --now fw-managed fw-rollback.timer 2>/dev/null; nft delete table inet fw_managed 2>/dev/null; rm -f /etc/nftables.d/fw_managed.nft /etc/nftables.d/fw_managed.nft.bak"
  done
  ```

---

## 五、生产安全、权限与按需启停

### 1. 正式多人运行时的安全设置
- **HTTPS 反代**：在前面配置 Nginx / Caddy HTTPS，将启动参数改回 `--host 127.0.0.1 --port 3001`。
- **审批门禁**：在 **「📋 变更审批与快照」** 开启 **`生产环境必须审批后下发`** 与 **`禁止自提自批`**；下发前自动保存快照，支持版本 Diff 对比与一键回滚。
- **RBAC 分级账号**：在 **「👥 权限与审计」** 按 `admin`（建议至少 2 个）、`operator`、`auditor`、`viewer` 建号并配置 `allowed_envs` 环境范围。
- **SSH 指纹校验**：固化 `known_hosts` 后开启 **`SSH 指纹校验`**。
- **定时审计与告警**：如长期在线，可在 **「📜 任务日志与定时」** 开启 **定时只读审计**（自动去重拉取拦截日志、命中计数与 `firewalld`/`ufw` 冲突状态），并在 **「📊 安全看板」** 配置企微/钉钉 Webhook。

### 2. 按需启停（平时下线，离线托管模式）
规则下发后已固化于各服务器 `/etc/nftables.d/fw_managed.nft` 并由 `fw-managed.service` 开机加载，停止控制台不影响现场防护。
- **下线**：进入 **「📊 安全看板」** → **「📦 安全下线检查 & 导出备份」** → 下载 `.db` 备份并妥善保存 `.env` → 执行 `docker compose down`（或 `docker stop fw-console`）。
- **再次调整**：执行 `docker compose up -d`（或 `docker start fw-console`）→ 登录进入 **「📊 安全看板」** → 点击 **「🔎 恢复上线只读巡检」**，确认各节点现状后修改策略并按第三节第 6 步下发。

---

## 六、常见报错排查

| 现象 | 排查方式 |
|---|---|
| `SSH 超时` | 管理机执行 `nc -vz -w 3 <目标IP> <真实SSH端口>`，核对端口是否非 `22`（如 `2222`）及跨网段 ACL |
| `SSH 认证失败` | 核对用户名、密码或私钥及 `sudo` 权限 |
| 容器连宿主机 SSH 被拦 | 确认控制台使用 `network_mode: host` 启动，且 `mgmt_net` 包含宿主机 IP |
| K8s Pod / 服务异常重启 | 立即移除该节点 `fw_managed` 表；核对 `pod_cidr`、`service_cidr` 与 CNI 端口策略后单台 worker 灰度 |
| 放行了端口但业务仍不通 | 目标机执行 `systemctl is-active firewalld ufw` 确认无双重拦截；Docker `-p` 映射端口走 `FORWARD`，需另行确认 `DOCKER-USER` |
| `delete table inet fw_managed` 提示不存在 | 该主机未下发或已自动回滚，处于干净状态 |
| 查看当前生效规则与命中计数 | 目标机执行 `nft list table inet fw_managed` |
| 查看最近内核拦截日志 | 目标机执行 `journalctl -k -n 50 \| grep "fw_managed drop:"` |
| 升级镜像后按钮无反应 | 浏览器按 `Ctrl+F5`（Mac `Cmd+Shift+R`）强制刷新 |
