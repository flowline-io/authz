# 管理员手册

1. **创建 Provider**：管理台 → 服务模板，填写 Origin 形式的 base_url。
2. **创建 App / Connection**：应用页可“发起 OAuth 授权”；连接页可“强制刷新”。密钥永不回显。
3. **账号池与项目授权**：创建 Pool，创建 Project（一次性显示 X-Project-Token 与 Webhook 签名密钥），添加绑定与订阅。
4. **访问控制规则**：按 priority 从小到大匹配，无命中默认 deny；可用策略模拟测试器验证。
5. **Passkey 绑定**：个人安全中心 → 绑定新 Passkey。
6. **Webhook 重放**：事件中心对 dead/failed 事件点击“重放”。
