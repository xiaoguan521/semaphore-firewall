# Semaphore UI Docker 部署（防火墙集中管理控制台）

30 台以内、单实例场景：一个容器 + SQLite，不需要单独的数据库容器。

使用独立的 **fw-console** 时，可从侧栏 **故障排查** 或服务器行的 **排查** 进入。参见 [现场排查步骤](./README-使用手册.md#已经遇到问题时)、[离线工具包](./README-内网部署.md#控制台无法登录时取得工具包) 和 [智能体排错指南](./.agents/skills/fw-troubleshoot/SKILL.md)。

下发后可用 **策略验证** 按增量、环境、单策略或全量验证多台主机的访问关系，点击矩阵查看明细，下载 CSV 或 JSON 报告。参见[策略验证使用说明](./README-使用手册.md#下发后验证多台主机之间的访问策略)。

## 部署步骤

在目标机器上（建议一台内网常开的管理机，不要放在要被管的 K8s 节点上）：

```bash
mkdir -p /opt/semaphore && cd /opt/semaphore
# 把 compose.yaml 和 .env.example 放到这里
cp .env.example .env
# 生成加密密钥并填入 .env
head -c32 /dev/urandom | base64
# 编辑 .env：填 SEMAPHORE_ADMIN_PASSWORD 和 SEMAPHORE_ACCESS_KEY_ENCRYPTION
chmod 600 .env
mkdir -p data config   # 若启动日志报 permission denied：chown -R 1001:1001 data config（容器内用户 uid 1001）
docker compose up -d
docker compose logs -f semaphore
```

启动后在本机访问 http://127.0.0.1:3000 ，用 .env 里的管理员账号登录。
compose 只把端口绑在 127.0.0.1，对外访问请走 HTTPS 反向代理（Caddy/Nginx）或 VPN/SSH 隧道，不要把 3000 直接暴露公网——这个控制台握有所有服务器的 SSH 密钥。

## 关键说明

- 镜像固定版本 `semaphoreui/semaphore:v2.20.23`，不要用 latest（官方多条版本线共用 latest 标签，可能拉到旧线）。升级时改版本号、`docker compose pull && docker compose up -d`，Semaphore 启动时自动迁移数据库。
- 官方还有纯开源构建的 `semaphoreui/semaphore-community` 镜像；默认镜像含 Pro 代码（无许可证时不启用）。介意的话换 community 镜像，配置不变。
- `SEMAPHORE_ACCESS_KEY_ENCRYPTION` 加密 Key Store 中保存的 SSH 密钥等秘密。设定后不要更换，否则已存密钥无法解密。
- 数据在 `./data`（SQLite）和 `./config`，备份就是打包这两个目录加 `.env`；恢复时原样放回再 `docker compose up -d`。
- 时区已设 Asia/Shanghai，定时纠偏任务按北京时间跑。

## 登录后要建的东西（顺序）

1. Key Store：加一把专用 SSH 密钥（只用于防火墙管理，不要复用个人密钥），公钥分发到 30 台机器的专用运维账号；
2. Repository：指向放 playbook 的 Git 仓库；
3. Inventory：按角色分组（web/db/docker/k8s_control/k8s_worker/public/internal）；
4. Variable Group：地址簿（mgmt_net、cluster_nodes、pod_cidr 等）和基线变量；
5. Task Template：检查（diff）、灰度、全量、应急封 IP、每日纠偏。

## 安全底线

- 控制台只放内网/VPN 后面，前面加 HTTPS；
- 管理员强密码，团队成员一人一号、按角色授权；
- SSH 专用密钥、专用运维账号。注意 playbook 要装包、写 systemd 服务和 nft 配置，运维账号实际需要较宽的 sudo（只放行 nft/systemctl 的限制 sudoers 跑不了这套骨架），靠专用密钥 + 控制台权限收口；
- .env 和备份文件按密钥材料保管。
