# FEC

- 先读 README.md、docs/ai/project-card.md、docs/ai/handoff.md。
- 保持固定编解码器与网络、自适应、认证彼此独立；后端改动必须跑逐字节向量测试和固定档基准。
- 独立 Rust 库，不依赖既有服务、项目或外置工具。对照依赖只放 dev/bench。
- 依赖或复用源码变更在 THIRD_PARTY.md 记来源和许可证。
- 实质工作按 ai-project-memory 更新交接并定向提交；不自动推送。
