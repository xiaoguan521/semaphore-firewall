# 报错速查

## 连接和身份
- SSH 超时 / Connection timed out / UNREACHABLE — 核对管理端到该机的路径、端口和管理来源。刚加载后失联先查回滚计时器。
- SSH 端口拒连 / Connection refused — 核对服务监听地址、端口和明确拒绝响应。
- SSH 认证失败 / Permission denied — 在任务日志区分 SSH 登录失败与远端命令无权，核对账号和认证类型。
- SSH 主机指纹校验失败 / Host key verification failed — 通过带外渠道确认身份，交管理员更新信任记录。
- Missing sudo password / become — 核对提权方式和所需权限，不发送密码或私钥。
- 密钥不匹配，无法解密主机凭据 — 查原数据卷及原密钥来源，参见控制台与迁移。

## 规则和工具
- mgmt_net 不能为空 / 禁止填写 / not in fw_zones.mgmt_net — 核实实际管理出口和真实 SSH 端口，使用最小网段。
- 本机未装 nft / 跳过语法校验 — 确认离线依赖，补齐后重新检查。
- Operation not permitted / Permission denied 读取内核规则失败 — 核实宿主机、命名空间和读取权限，不能当作空表。
- No such file or directory — 先看失败的是 nft 查表、读取配置还是剧本加载，分别核对内核表、持久文件或镜像内路径。
- 规则漂移 / CONFLICT — 先读漂移详情，核对表、关键链、配置文件及其他防火墙。不要自动停用服务。
- 目标主机身份已变化 / 旧结果未写入 — 核实主机身份和地址，刷新后重新检查该机。

## 登录、授权与审批
- 401 / 未登录 — 重新登录，检查 Cookie 与 HTTPS。
- 403 / 无权操作 / 生产环境强制审批 — 核对角色、授权环境和审批设置。审批开关不能替代环境权限。
- 409 / 快照发生修改 / 目标主机已变化 — 比对草稿、原目标和当前目标，确认后重新提单。
