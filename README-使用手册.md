# 防火墙集中管理控制台（fw-console）使用手册

本手册说明控制台的标准配置、策略编排、灰度下发、应急回滚与按需启停步骤。

---

## 一、部署前提

1. **网络模式**：控制台 `compose.yaml` 使用 `network_mode: host`，避免容器网桥动态变更网段导致无法访问宿主机 SSH。
2. **账号权限**：被管服务器支持 `root` 或具有 `sudo` 权限的普通账号（推荐专用运维账号 `fwops` + SSH 私钥 + 免密 `sudo`）。
3. **主机命名规范**：主机名仅使用英文字母、数字、短横线、下划线或点（如 `nw-master1`、`code-scan`）；中文名称填写在「备注」字段。
4. **SSH 端口**：录入前在目标机确认实际监听端口（`ss -tlnp | grep sshd`）。
5. **现有防火墙核对**：若目标机默认运行 `firewalld` 或 `ufw`（如麒麟 V10），先执行 `firewall-cmd --list-all`（或 `ufw status`）记录已有规则，确认迁入本控制台后再停用原服务，避免双重拦截。

---

## 二、标准配置流程

### 1. 导入服务器
进入 **「🖥️ 服务器管理」**：
- 单台添加：点击 **「+ 添加服务器」**，填写主机名、IP、真实 SSH 端口、用户名、密码或私钥、所属环境（`prod` / `qa` / `test` / `infra`）、业务标签及备注。
- 批量导入：点击 **「📥 批量导入」**，下载 CSV 模板填写后上传（列顺序：`主机名,IP地址,SSH端口,用户名,认证方式,密码或私钥,所属环境,业务标签(分号分隔),备注`）。
- 密码与 SSH 私钥在数据库中采用 Fernet（AES-128-CBC + HMAC-SHA256）加密存储，密钥来自 `.env` 中的 `SEMAPHORE_ACCESS_KEY_ENCRYPTION`。

### 2. 配置外部地址簿
进入 **「🌐 外部地址簿」**，替换示例网段：
1. **`mgmt_net`（必选）**：填入允许 SSH 登录的所有管理来源 IP/网段，必须同时包含：
   - 控制台管理机 IP
   - 运维人员办公电脑 / 跳板机 / Jenkins IP
   - 试点阶段可使用快捷按钮填入 `10.0.0.0/8` 或 `192.168.0.0/16`，正式上线前按最小权限收紧。
2. **`pod_cidr` 与 `service_cidr`（K8s 集群必选）**：在 K8s master 上查询实际值并填入：
   ```bash
   kubectl cluster-info dump | grep -m1 service-cluster-ip-range
   kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.podCIDR}{"\n"}{end}'
   ```

### 3. 批量摸底与网络关系探测
进入 **「🖥️ 服务器管理」**：
1. 勾选目标主机（不勾选则作用于当前筛选环境或全部主机），点击 **「🔍 摸底」**（默认 10 台并发）。确认状态为绿色 **`在线正常`**；若显示失败，直接查看 **「📜 任务日志与定时」** 的「结果摘要 / 原因」列。
2. 点击 **「📡 探测」**（只读采集 `ss` 活跃连接及常用端口 0.4s TCP 探测，10 台并发）。
3. 点击 **「✨ 待确认连接」**：
   - 可在顶部增删常用探测端口（默认 15 个常用端口已高亮选中，支持一键切换达梦 `5236`、金仓 `54321`、Oracle `1521`、Nacos `8848` 等），保存后对下次探测生效。
   - 勾选确认后的连接，点击 **「一键转为放行策略」**。

### 4. 配置访问策略
进入 **「🔀 访问策略」**。规则按自上而下首条匹配执行：
- **`#0`（内置 `ALLOW`）**：`mgmt_net` → 全部主机 SSH 端口。
- **`#10, #20...`（自定义）**：支持 `ALLOW` / `DENY`、调整优先级（`↑` / `↓`）、启停与编辑。
- **`#9999`（内置 `ALLOW`）**：在 **「🏢 环境与隔离域」** 中开启了「同环境默认互通」的环境。
- **`#END`（兜底 `DROP`）**：未命中上方任何规则的宿主机入站流量一律拒绝并限速记日志，不同环境默认相互隔离。

**方向选择原则**（防火墙仅控制入站，已建立连接的回包自动放行）：
- **单向访问**：适用于单一发起方场景（如 `App → DB:3306`、`业务机 → Harbor:443`、`Jenkins → 业务机:22`）。
- **双向互访**：仅用于双方互相主动建连场景（如 DB 主从同步、K8s 节点间通信）。

**K8s 集群必配策略**：
1. 放行虚拟网段：源 `外部地址簿: pod_cidr,service_cidr` → 目标 `K8s 节点`，动作 `ALLOW`，协议 `ANY`。
2. 放行节点间通信：同一套 K8s 节点之间配置 `双向互访` `ALLOW`，包含控制面端口（`6443`、`2379-2380`、`10250`、`10256-10259`）及对应 CNI 端口（Flannel `UDP 8472`；Calico `TCP 179`、`UDP 4789`；Cilium `UDP 8472` 或 `6081`、`TCP 4240`）。

**管理机自身必配策略**：
- 若对运行 `fw-console` 的宿主机执行下发，须先放行控制台端口（如 `TCP 3001`）及该宿主机其他对外服务端口。

**策略检查**：
- 点击 **「🧪 冲突与冗余检测」** 排查冲突、重复、遮蔽与孤儿策略。
- 在 **「🖥️ 服务器管理」** 点击主机行 **「生效规则」** 核对解析后的具体 IP 和端口。
- 在 **「🗺️ 连通拓扑图」** 中切换 **「单机明细 / 按业务层聚合」** 查看整体关系；点击连线在右下角面板查看并编辑对应策略；使用顶部 **「🔎 路径仿真」** 验证任意 `源 → 目标 + 协议/端口` 的判定结果。

---

## 三、检查与分批下发

1. **只读检查**：勾选目标主机或选择环境筛选后点击 **「📋 检查」**，确认 `nft -c -f` 语法校验通过且 diff 符合预期。
2. **灰度顺序**：
   1. 先下发 1 台非 K8s、非管理机的测试机，验证 SSH 及业务端口正常。
   2. 再按环境分批下发（例如 `test` → `qa` → `infra` → `prod`）。K8s 集群先下发 1 台 worker，确认 `kubectl get nodes`、`kubectl get pods -A`、`kubectl exec/logs` 正常后再下发其余节点。
   3. 首次全部通过后，后续日常变更可使用全量下发。
3. **执行特性**：
   - 下发固定为 `serial: 1`（串行执行、单台失败即停），并内置 180 秒自动回滚定时器（新建 SSH 验证通过后自动取消）。
   - 任务启动时会将当前地址簿与策略快照写入独立临时目录，执行期间修改页面草稿不会影响当前正在运行的任务，需下次重新下发后生效。

---

## 四、停止任务与回滚

### 1. 停止运行中的任务
- **页面操作**：点击日志抽屉右上角或 **「📜 任务日志与定时」** 表格行内的 **「⏹️ 停止任务」**。
- **命令行操作**：
  ```bash
  docker exec fw-console pkill -TERM -f ansible-playbook
  # 或重启容器
  docker-compose restart fw-console
  ```

### 2. 回滚目标服务器规则
- **下发验证失败（3 分钟内）**：等待目标机 `fw-rollback.timer`（180 秒）自动恢复旧配置（首次下发自动删表）。
- **手动回退至上一版**：
  ```bash
  cp /etc/nftables.d/fw_managed.nft.bak /etc/nftables.d/fw_managed.nft && nft -f /etc/nftables.d/fw_managed.nft
  ```
- **移除本程序创建的全部规则（恢复入站全放行）**：
  ```bash
  systemctl disable --now fw-managed fw-rollback.timer 2>/dev/null; nft delete table inet fw_managed 2>/dev/null; rm -f /etc/nftables.d/fw_managed.nft /etc/nftables.d/fw_managed.nft.bak
  ```
  > 仅影响执行命令的当前主机，不会修改 `firewalld`、`iptables`、Docker 或 K8s 的原有链。
- **从跳板机批量移除**：
  ```bash
  for ip in 192.168.8.3 192.168.8.4 192.168.8.5; do
    ssh -o ConnectTimeout=3 root@$ip "systemctl disable --now fw-managed fw-rollback.timer 2>/dev/null; nft delete table inet fw_managed 2>/dev/null; rm -f /etc/nftables.d/fw_managed.nft /etc/nftables.d/fw_managed.nft.bak"
  done
  ```

---

## 五、生产安全与权限设置

1. **HTTPS 访问**：正式多人使用时，在控制台前面配置 Nginx / Caddy HTTPS 反向代理，并将控制台绑定地址改回 `127.0.0.1`。
2. **变更审批门禁**：在 **「📋 变更审批与快照」** 开启 **`生产环境必须审批后下发`** 与 **`禁止自提自批`**。变更单执行前与手动下发前系统均会自动生成快照，支持版本 Diff 对比与一键回滚。
3. **多账号 RBAC**：在 **「👥 权限与审计」** 按角色创建账号：
   - `admin`：全权限、审批、回滚、账号管理（建议至少配置 2 个）。
   - `operator`：维护主机/策略草稿、提交变更、运行摸底/探测/检查。
   - `auditor`：只读访问及查看完整操作审计日志。
   - `viewer`：只读访问（可按 `allowed_envs` 限定可见环境）。
4. **SSH 指纹校验**：完成首次纳管并固化 `known_hosts` 后，在 **「📋 变更审批与快照」** 开启 **`SSH 指纹校验`**。
5. **定时审计与告警**：如控制台长期在线，可在 **「📜 任务日志与定时」** 开启 **定时只读审计**（自动去重采集 `fw_managed drop:` 日志、策略命中计数与 `firewalld`/`ufw` 冲突状态），并在 **「📊 安全看板」** 配置企微/钉钉 Webhook 告警。

---

## 六、按需启停（离线托管模式）

规则下发后已固化在各目标机 `/etc/nftables.d/fw_managed.nft` 并由 `fw-managed.service` 开机加载，停止控制台不影响现场防护。

1. **下线步骤**：
   1. 在 **「📊 安全看板」** 点击 **「📦 安全下线检查 & 导出备份」**，确认无运行中任务并下载 `.db` 备份文件。
   2. 妥善保存 `.env` 文件（包含解密所需的 `SEMAPHORE_ACCESS_KEY_ENCRYPTION`）。
   3. 执行 `docker-compose down` 停止容器。
2. **恢复调整步骤**：
   1. 执行 `docker-compose up -d` 启动控制台。
   2. 在 **「📊 安全看板」** 点击 **「🔎 恢复上线只读巡检」**，确认各主机状态后进行策略变更与下发。

---

## 七、常用排查命令

| 场景 | 命令 |
|---|---|
| 验证管理机到目标机 SSH 端口连通 | `nc -vz -w 3 <目标IP> <SSH端口>` |
| 查看目标机生效规则与命中计数 | `nft list table inet fw_managed` |
| 查看目标机最近拦截日志 | `journalctl -k -n 50 \| grep "fw_managed drop:"` |
| 检查目标机开机加载服务状态 | `systemctl status fw-managed` |
| 升级镜像后前端按钮异常 | 浏览器按 `Ctrl+F5`（Mac `Cmd+Shift+R`）强制刷新 |
