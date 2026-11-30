# 安全边界

订阅令牌是 bearer credential。拥有它的人能读取节点认证信息。不要在公开 issue 中发送订阅 URL、完整 manifest、私钥、ACME 私有目录或未经审查的服务日志。

公网 HTTPS 仅暴露 `/sub/<令牌>` 订阅路径，`/traffic` 及其他路径一律返回 404；内部健康检查 `/healthz` 仅监听本机回环地址。

泄露订阅令牌：编辑仓库外 manifest 的 `subscription_token` 为新的安全随机值，审阅 plan 后 apply。若节点密码也已泄露，还需轮换 UUID/密码/Reality 密钥；仅换订阅令牌不会撤销已导入节点。

报告漏洞请先移除凭证与个人信息，在 GitHub 仓库创建最小复现 issue。没有私人漏洞通道时不要公开可利用的真实凭证，可先提出建立私密沟通渠道的请求。

本项目没有远程管理 API。不要将 Python loopback 服务直接暴露公网。Nginx 禁止请求日志，IP 证书续期失败不会退回 HTTP。内部健康检查不替代系统监控或外部到期告警。
