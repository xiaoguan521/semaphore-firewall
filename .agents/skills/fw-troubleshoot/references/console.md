# 控制台打不开、登录与迁移

## 区分入口
- 在管理机运行 `bash scripts/diagnose-console.sh`。默认检测本机 127.0.0.1 的 3001 端口和 /api/ping，预期返回 ok 为 true。自定义端口用 --port 指定。本机可用且浏览器打不开时检查隧道、HTTPS 反代、域名与代理转发路径。回环地址只在对应主机可访问。
- 仓库内的 fw-console 使用 `docker compose -f compose.fw-console.yaml ps fw-console`。仓库根目录的 compose.yaml 默认运行 Semaphore，端口 3000。内网单容器部署通常在 /opt/fw-console 下使用自己的 compose.yaml，进入实际部署目录核对服务名后再运行 `docker compose ps fw-console`。
- 容器未运行或健康检查失败时，本机查看 `docker logs --tail 80 fw-console`，留意端口占用、数据目录挂载、权限、磁盘空间及启动错误。不要直接回传原始日志，不重启整个 Compose 项目。

## 登录问题
- 在同一域名和协议下重新登录。反复回登录页时核对是否通过 HTTPS 访问、反代是否正确传递 Cookie、FW_COOKIE_SECURE 与访问方式是否匹配。不要分享 Cookie。
- 由管理员核对账号启用状态。初始化密码只用于建立初始账号，改环境变量不会重置已有数据库的密码。登录成功但没有按钮时查看「同步与权限」。

## 迁移与凭据
- 核对实际镜像版本和 /app/data 对应的主机目录。若出现全新空库，先查挂载与备份，不要继续录入或覆盖原库。
- 出现「无法解密主机凭据」时，由密钥保管人核对原密钥来源。FW_SECRET_KEY 非空时优先使用，其次是 SEMAPHORE_ACCESS_KEY_ENCRYPTION。不可让用户发送密钥、.env 或数据库，不要生成新密钥覆盖。
- 恢复原配置前保全数据库、密钥和原部署文件。Compose 修改环境变量后，单纯 restart 不会更新容器环境。经授权在原项目中按原 Compose 文件重新创建 fw-console 服务，保留数据卷。验证登录、主机数和一台授权主机的只读摸底。
- 老库策略列表非空时升级不会自动追加默认三条隔离策略。列表为空才在初始化时写入。先确认环境与业务意图，不要清空策略表或靠重启恢复自定义策略。
