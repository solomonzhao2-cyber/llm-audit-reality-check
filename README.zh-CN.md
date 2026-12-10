# LLM 开源源码赏金审计：一份实测复盘与方法论工具包

> **项目性质**：实战经验报告 + 可复现防御性方法论工件（非“全自动 0-day 扫描器”，作为研究存档发布，不承诺长期功能维护）。
>
> [English Full Report (`README.md`)](./README.md)

## 一句话核心结论

**建议积极使用 AI 做安全审计，但不要指望“全自动静态扫描成熟开源主干”直接产出漏洞赏金。**

我们在严格沙箱边界下构建了双模型三棒静态审计管线 + 四字段自动降级 + 事前查重 + Stage 4.5 零网络容器单测验证，实测了 12 个在赏金范围内的成熟开源项目（约 42 条静态候选，经自动降级、查重与灰盒核验后仅剩 1 条端到端复现机制，在最终成本过滤后主动放弃，**0 提交**）。核心观察如下：
- **AI 高杠杆环节**：漏洞模式先验、快速跨文件穷举调用链与 Guard、辅助编写并在零网络沙箱内执行修复前后单测。
- **全自动模式的结构性瓶颈**：安全直觉中真正决定产出价值的最后两环——**系统专属安全不变量（Oracle，活在代码之外的产品定位与契约里）** 与 **成本过滤器（Cost Filter，通用模型因 RLHF 缺乏拒稿代价而倾向多报，且缺少闭源拒单负样本，难以可靠判断 Triager 是否会按 WAD/Informative 关单）**——无法仅靠堆叠静态自动化阶段解决。

更现实的高效分工是 **Copilot 模式**：**人类优先聚焦增量变更或自建测试环境、给出 10 行显式业务不变量并掌管提交成本标尺；机器负责高强度的调用链穷举、跨仓对照与零网络隔离实证。**

---

## 本仓库可直接复用的三件交付物

1. **防目标反噬的 Agent 沙箱编排底座（[`harness/run_pipeline.py`](./harness/run_pipeline.py)）**
   - 纯 Python 标准库实现（零第三方依赖）：自动剥离 `GITHUB_TOKEN`、禁用 Git Hooks、限制只读命令白名单（剔除 `find -exec` / `rg --pre` 逃逸向量）、单文件写锁、每棒前后校验工作树与 `.git/config` 指纹。
2. **显式编码的人类研判方法论（[`methodology/`](./methodology/)）**
   - [`GREYBOX_CHECKLIST.md`](./methodology/GREYBOX_CHECKLIST.md)：从事前查重（`triage_check.py`）到闭源契约核验的灰盒 SOP。
   - [`THREAT_MODEL_RULES.md`](./methodology/THREAT_MODEL_RULES.md)：强制威胁模型四字段与代码层自动降级规则。
   - [`coverage_ledger.py`](./harness/coverage_ledger.py)：父进程独占维护的轻量模块覆盖台账，支持同 Commit 跳过首棒续跑后续模块。
3. **零网络隔离单测验证器与脱敏实证案例（[`harness/verify_finding.py`](./harness/verify_finding.py) & [`examples/`](./examples/)）**
   - 支持无网只读 Docker 容器或 macOS `sandbox-exec`（禁网、禁写、禁读 `$HOME`）执行 `BEFORE_FIX`（复现越界）+ `AFTER_FIX`（最小补丁阻断）双向断言。
   - [`examples/worked-example-m2m-scope/`](./examples/worked-example-m2m-scope/WALKTHROUGH.md) 记录了脱敏抽象后的多冒号 OAuth2 Scope 截断案例，从静态命中、测试沙盒验签到最终因文档两段式假设而主动放弃交单的完整决策过程。

## 快速本地自检

```bash
python3 tests/test_harness.py
python3 harness/verify_finding.py --run-harness-only examples/worked-example-m2m-scope/scope_check_test.mjs
```

---

## 研发全链路配套工具（Related Tools）

- **日常提交阶段 → [`agent-commit-gate`](https://github.com/solomonzhao2-cyber/agent-commit-gate)**：在进入专项安全审计前，用 Git `pre-commit` + 暂存区 `SHA-256` 独立审查回执守住每次提交，物理拦截主 Agent 长上下文偷懒跳步或审后暗改。
- **打包交付阶段 → [`cross-platform-delivery-skill`](https://github.com/solomonzhao2-cyber/cross-platform-delivery-skill)**：工具通过验证、准备从 Mac 打包交付给非技术 Windows 用户时，通过三道关卡与 ZIP 字节头校验解决乱码、微信拦截与杀软误杀。
