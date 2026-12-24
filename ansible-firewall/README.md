# ansible-firewall：30 台以内集中防火墙管理骨架

Semaphore UI（Docker）+ Ansible。规则声明在 Git 里，Semaphore 负责点运行、定时和留日志。

## 设计要点

- 分组按角色：web / db / docker / k8s_control / k8s_worker / public / internal，一台机器可进多组，规则叠加；
- 规则四层：基线（playbooks/group_vars/all.yml）+ 组（fw_rules_<组名>）+ 单机（fw_host_rules）+ 临时封 IP（带过期）；
- 地址簿 fw_zones：规则只引用 mgmt_net / cluster_nodes / pod_cidr 等名字，不写裸 IP；
- 每台只维护自己的 nftables 表 `inet fw_managed`，只管宿主机入站，默认拒绝；
  不碰 forward/nat，不动 Docker、kube-proxy、CNI 的链；
- 下发带保险：备份旧配置、180 秒定时回滚（同时恢复配置文件，重启不会把坏配置加载回来）、新 SSH 验证通过才取消回滚；apply 默认串行 1 台，一台失败即停；
- 开机由 fw-managed.service 加载，重启不丢规则。

## 上手顺序

1. 把本目录推到一个 Git 仓库（私有）；
2. `cp inventory/hosts.ini.example inventory/hosts.ini`，填真实机器；
3. 改 `playbooks/group_vars/all.yml` 地址簿：mgmt_net 必填真实管理网段，
   cluster_nodes / pod_cidr / service_cidr 按实际集群填；
4. 按 CNI 补 k8s_control / k8s_worker 里的 CNI 端口；
5. Semaphore 里建：Key Store（专用 SSH 密钥）→ Repository（本仓库）→
   Inventory（inventory/hosts.ini）→ 任务模板：
   - 检查：playbooks/check.yml
   - 灰度：playbooks/apply.yml + --limit 每组一台
   - 全量：playbooks/apply.yml
   - 应急封 IP：playbooks/block-ip.yml，变量 block_ip / block_hours
   - 审计：playbooks/audit.yml
   - 每日纠偏：定时跑 apply.yml 并设变量 fw_force_reload=true，恢复表内规则并保留已有的临时封禁集合。

## 上线前必做

- 先在一台测试机跑 check 看 diff，确认 SSH 来源网段写对，再 apply；
- K8s 节点先灰度一台 worker，验证 Pod 通信、NodePort、kubectl exec/logs 正常；
- Docker 机器确认发布端口策略：只绑 127.0.0.1 走反代，或另做 DOCKER-USER 规则
  （INPUT 规则管不住 Docker 发布端口，见 playbooks/group_vars/docker.yml）；
- 运维账号需要较宽 sudo（装包、systemd、nft 都要），只放行 nft/systemctl 跑不了；靠专用密钥和 Semaphore 权限收口；
- mgmt_net 必须包含 Semaphore 机器连各服务器时的源 IP，fw_ssh_port 必须与 ansible_port 一致（角色里有断言）；

## 已知边界

- 只管入站；出站默认放行（应急封 IP 是入站封禁）；
- 临时封 IP 到期自动解除。删表重建或主机重启后需重新核对，长期封禁写进规则。
- IPv6 规则与 IPv4 同表生成，地址簿里写 v6 网段即可；
- 未在真实机器上验证过，属骨架：首次下发务必灰度 + 保留带外/控制台救援通道。
