# Kubernetes 服务与 NodePort

## 判断问题发生在哪一段
- 记录命名空间、Service、入口节点和示例端口，区分 NodePort、Service port 与实际 targetPort。先在已有授权的集群上下文查看指定 Service 和对应 EndpointSlice，确认有就绪后端。没有就绪端点时优先排查选择器和应用健康。
- 在有只读权限的管理终端先用 `kubectl config current-context` 确认集群。例如核查命名空间 demo 的 web 服务时，依次查看 `kubectl -n demo get service web -o wide` 和 `kubectl -n demo get endpointslice -l kubernetes.io/service-name=web -o wide`。替换成现场名称，必要时用 describe 查看流量策略和端点就绪状态。
- 确认流量策略、代理实现、CNI 和 NetworkPolicy。externalTrafficPolicy 为 Local 时核对入口节点是否有本地就绪端点。核对客户端来源是否被转换、实际后端是否在其他节点。
- 只在实际经由的节点核对 input 或 forward、显式拒绝和临时集合。不同代理或数据路径可能不经过相同的主机链。不要把所有 NodePort 问题都归为 fw_managed，也不要把宿主机无监听当作服务不存在。

## 验证
- 按实际入口、转发后目标端口和观测到的源地址核对。若使用地址簿，确认 Pod 与 Service 网段来自当前集群。不要为排错开放整个集群网段。
- 先检查单个入口节点。经批准变更后，从原客户端同时验证预期允许的业务路径和应继续阻断的路径，检查端点状态和节点健康。
