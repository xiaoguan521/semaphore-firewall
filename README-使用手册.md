# 防火墙集中管理控制台（fw-console）生产使用手册（实战避坑版）

> 本手册结合现场真机（银河麒麟 V10 `nftables v0.9.6` + Ubuntu 22.04 + K8s + Harbor/Jenkins）实战踩坑整理。**首次下发前务必看完第 1 节「五条红线」。**

---

## 一、五条血泪红线（下发前必查，违者必踩坑）

### 红线 1：`mgmt_net` 必须包含「你自己电脑/跳板机 IP」
- **踩坑现象**：只填了管理机 IP，下发后自己 SSH 连不上服务器（甚至网页 `3001` 打不开）。
- **正确做法**：进入 **「🌐 外部地址簿」→ 编辑 `mgmt_net`**，删掉默认示例 `203.0.113.0/24`，填入：
  - 你的办公电脑 / 跳板机 / Jenkins IP（或网段）
  - 管理机自身 IP
  - 不确定精准网段时，内网试点阶段可先用快捷按钮填入 `10.0.0.0/8` 或 `192.168.0.0/16`，**验证通过后再逐步收紧**。
- **补充**：控制台 `compose.yaml` **务必使用 `network_mode: host`**，避免 Docker 网桥在每次 `down && up` 后动态更换 `172.23/172.24` 网段，导致容器连自己宿主机 SSH 被拦。

### 红线 2：K8s 节点必须先放通「虚拟网段 + CNI + 控制面端口」
- **踩坑现象**：只配置了物理机 IP 之间的策略，下发后 Pod 访问宿主机 DNS / kubelet / 健康检查 / apiserver 被默认 `DROP`，**导致 K8s 服务大面积重启**。
- **正确做法**（在 K8s master 上先查真实网段）：
  ```bash
  # 查 Service CIDR
  kubectl cluster-info dump | grep -m1 service-cluster-ip-range
  # 查 Pod CIDR
  kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.podCIDR}{"\n"}{end}'
  ```
  1. 在 **「🌐 外部地址簿」** 分别填入真实的 **`pod_cidr`** 和 **`service_cidr`**；
  2. 在 **「🔀 访问策略」** 添加策略（**光填地址簿不会自动放行！**）：
     - **动作**：`ALLOW`，**方向**：`单向访问`
     - **源**：`外部地址簿` → `pod_cidr,service_cidr`
     - **目标**：全部 K8s 节点
     - **协议 / 端口**：`ANY`
  3. 确保同一套 K8s 节点之间 **`双向互访` `ALLOW`**：
     - 通用控制面端口：`6443`、`2379-2380`、`10250`、`10256-10259`
     - 按实际 CNI 补充：
       - **Flannel**：`UDP 8472`
       - **Calico**：`TCP 179`（BGP）、`UDP 4789`（VXLAN）
       - **Cilium**：`UDP 8472`（或 `6081`）+ `TCP 4240`

### 红线 3：核对非标 SSH 端口 + 主机名必须用英文
- **踩坑现象**：
  - 服务器实际 SSH 监听 `2222`，控制台默认填了 `22`，导致一直超时；
  - 主机名填了中文（如 `代码扫描`、`本机`），在 Ansible 日志/JSON 中出现 `\u672c\u673a` 转义或匹配异常。
- **正确做法**：
  - 主机名一律用英文/数字/短横线（如 `code-scan`、`nw-master1`），中文写到 **「备注」** 字段；
  - 录入前确认每台机器真实 SSH 端口（`ss -tlnp | grep sshd`）。

### 红线 4：严禁直接对全量机器点 `下发`
- **正确节奏**：**`摸底` → `自探测互通` → `检查(diff)` → `单机灰度` → `观察验证` → `分批扩面`**。
- **先后顺序**：
  - 先发 **1 台最不核心的非 K8s 测试机**；
  - 跑控制台的宿主机**放最后**，且必须提前放行控制台端口（`3001`）！
  - K8s 集群**先只发 1 台 worker**，确认 `kubectl get nodes`、`kubectl get pods -A`、`kubectl exec/logs` 全部正常后再发其他节点。

### 红线 5：提前确认目标机现有防火墙（`firewalld` / `ufw`）
- **踩坑现象**：麒麟 V10 等系统默认开启 `firewalld`，出现双重 `DROP`（`fw_managed` 放行了业务端口也被 `firewalld` 拦住）。
- **正确做法**：`摸底` / `审计` 看到 `firewalld` 为 `active` 时，先导出 `firewall-cmd --list-all` 核对并迁移规则，再按需停用 `firewalld`（`systemctl disable --now firewalld`）。

---

## 二、标准使用流程（SOP）

### 第 1 步：导入服务器（支持普通 `sudo` 账号）
- 进入 **「🖥️ 服务器管理」**：点击 **「+ 添加服务器」** 或 **「📥 批量导入」**（下载 CSV 模板用 Excel 填好上传）。
- **账号要求**：不需要必须用 `root`，**普通账号 + `sudo` 权限**即可（密码登录自动复用登录密码提权；私钥登录推荐专用账号 `fwops` + `NOPASSWD:ALL`）。
- **凭据安全**：服务器密码/私钥使用 `.env` 中 `SEMAPHORE_ACCESS_KEY_ENCRYPTION` 经 **Fernet（AES-128-CBC + HMAC-SHA256）** 加密后存入 SQLite。

### 第 2 步：配置外部地址簿
- 进入 **「🌐 外部地址簿」**：
  - `mgmt_net`：管理入口网段（必改，参考红线 1）
  - `pod_cidr` / `service_cidr`：K8s 虚拟网段（有 K8s 必改，参考红线 2）

### 第 3 步：摸底 & 自探测现场网络关系
1. 先点 **「🔍 摸底当前范围」**，确认所有待纳管机器都是绿色 **`在线正常`**（如有红色 `失联离线`，先在任务列表「结果摘要」看原因：是超时、端口不对、还是密码错）。
2. 点 **「📡 自探测互通关系」**（并发 10 台、纯只读 `ss` 活跃连接 + 自定义常用端口 0.4s 探测）。
3. 点 **「✨ 待确认连接」**：
   - 顶部可随时勾选/增删探测端口（默认 15 个常用端口自动蓝色高亮，含达梦 `5236`、金仓 `54321`、Oracle `1521`、Nacos `8848` 等快捷标签）；
   - 勾选确认后的连接，点 **「一键转为放行策略」**。

### 第 4 步：编排访问策略 & 拓扑仿真核对
1. 进入 **「🔀 访问策略」**：
   - 不同环境（`prod` / `qa` / `test` / `infra`）默认严格隔离；
   - 跨环境公共服务（Harbor、Jenkins、GitLab）优先配 **`➡️ 单向访问`**（仅允许源主动连目标，禁止反向）；
   - 需要绝对禁止某些组合时，配 **`⛔ 显式拒绝 (DENY)`** 并把优先级调小（排在前面）；
   - 点击 **「🧪 冲突与冗余检测」** 检查是否有冲突、重复、孤儿规则；
   - **重要**：改完规则后，先点 **「🖥️ 服务器管理」** 对应主机行的 **「生效规则」** 核对解析后的具体 IP 和端口！
2. 进入 **「🗺️ 连通拓扑图」**：
   - 节点多时切到 **「按业务层聚合」**；
   - 点击任意**连线**，右下角悬浮面板直接显示并可编辑起作用的策略；
   - 使用顶部 **「🔎 路径仿真」**（输入 `源 → 目标 + 协议/端口`）提前确认是绿线 `ALLOW` 还是红线 `DENY / DEFAULT_DROP`。

### 第 5 步：检查（diff）→ 单机灰度 → 分批下发
- **单机**：在服务器行先点 **「检查」**，确认无误再点 **「下发」**；
- **按环境**：点击上方环境筛选按钮（如 `生产环境`、`质检/预发环境`）→ 先点 **「📋 检查(diff)」** → 再点 **「🚀 安全下发」**。
- **速度说明**：下发默认 `serial: 1`（串行、一台失败即停），24 台全量约 6–10 分钟，这是安全设计。
- **下发期间改了草稿怎么办？** 不影响正在跑的这一批（启动时已打快照到独立临时目录），改完的新内容要等下次再执行下发才会生效。

### 第 6 步：上线后开启风控门禁（正式多人使用）
- **「📋 变更审批与快照」**：开启 **`生产环境必须审批后下发`** 与 **`禁止自提自批`**；
- **「👥 权限与审计」**：至少创建 2 个 `admin`（双人复核），其余人员按 `operator` / `auditor` / `viewer` 授权并配置 `allowed_envs` 环境范围；
- **控制台访问**：前面套 **Nginx / Caddy + HTTPS** 反代，不要长期裸露 HTTP。

---

## 三、应急停止与回滚速查（出问题先看这里）

### 1. 立刻停止正在进行的下发任务
- **网页端**：在右侧日志抽屉右上角（或 **「📜 任务日志与定时」** 表格行里）直接点红色 **「⏹️ 停止任务」**；
- **命令行兜底**：
  ```bash
  docker exec fw-console pkill -TERM -f ansible-playbook
  # 或直接重启容器
  docker-compose restart fw-console
  ```

### 2. 回滚 / 撤销某台服务器的防火墙规则
- **刚加载完 SSH 就断了（3 分钟内）**：等待 **`180s` 自动回滚定时器** 自动恢复旧规则（首次下发会自动删表）。
- **超过 3 分钟或想主动彻底恢复**（在目标机或 VNC 上执行）：
  ```bash
  systemctl disable --now fw-managed fw-rollback.timer 2>/dev/null; nft delete table inet fw_managed 2>/dev/null; rm -f /etc/nftables.d/fw_managed.nft /etc/nftables.d/fw_managed.nft.bak
  ```
  > 只影响当前这一台服务器，完全不碰服务器原有的 `firewalld` / `iptables` / Docker / K8s 规则！
- **从跳板机（如 Jenkins）批量恢复多台**：
  ```bash
  for ip in 192.168.8.3 192.168.8.4 192.168.8.5; do
    echo "=== 恢复 $ip ==="
    ssh -o ConnectTimeout=3 root@$ip "systemctl disable --now fw-managed fw-rollback.timer 2>/dev/null; nft delete table inet fw_managed 2>/dev/null; rm -f /etc/nftables.d/fw_managed.nft /etc/nftables.d/fw_managed.nft.bak; echo DONE"
  done
  ```
- **若提示 `No such file or directory: delete table inet fw_managed`**：说明该机器上已经没有我们的规则表（未下发或已自动回滚），属于干净状态。

---

## 四、按需启停（平时下线，零攻击面模式）

规则下发完成后已固化在各服务器 `/etc/nftables.d/fw_managed.nft` 并由 `fw-managed.service` 开机自启，**下线控制台不影响现场防护**。

1. **策略稳定后安全下线**：
   - 打开 **「📊 安全看板」** → 点 **「📦 安全下线检查 & 导出备份」**，确认无运行中任务并下载 `.db` 备份；
   - 单独保管好 `.env`（含加密密钥，丢失后备份库里的密码/私钥无法解密）；
   - 执行 `docker-compose down`。
2. **日后再次调整防火墙时恢复上线**：
   - 执行 `docker-compose up -d`；
   - 打开 **「📊 安全看板」** → 点 **「🔎 恢复上线只读巡检」**，确认各节点现状无漂移后再改策略与下发。

---

## 五、常用排查命令速查

| 现象 | 先查命令 / 操作 |
|---|---|
| 任务列表报 `SSH 超时` | 管理机跑 `nc -vz -w 3 <目标IP> <真实SSH端口>`；确认是不是非 `22` 端口（如 `2222`）或跨网段 ACL 未通 |
| 容器连自己宿主机 SSH 被拦 | 确认 `compose.yaml` 使用了 `network_mode: host` |
| K8s Pod / 服务重启 | 立即按第三节删掉该节点 `fw_managed` 表；补齐 `pod_cidr`、`service_cidr` 和 CNI 端口后重新灰度 1 台 worker |
| `nft` 规则或计数器查看 | 目标机跑 `nft list table inet fw_managed` |
| 某台被拒日志查看 | 目标机跑 `journalctl -k -n 50 \| grep "fw_managed drop:"` |
| 升级后页面按钮没反应 | 浏览器按 `Ctrl+F5`（Mac 为 `Cmd+Shift+R`）强刷缓存 |
