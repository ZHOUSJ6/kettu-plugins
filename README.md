# kettu-plugins

基于 [KettuAI/plugins](https://github.com/KettuAI/plugins) 官方规范初始化的 Kettu 插件仓库。每个插件作为一个独立的小写命名子目录存放在仓库根目录下。

## 插件列表

| 插件 | 分类 | 说明 |
| :--- | :--- | :--- |
| [安全凭证存储库](credential-vault/README.md) | 效率 | 本地加密登录信息和 API 密钥，按域名审批填表和请求 |

## 目录结构

```text
.
├── .github/workflows/ci.yml   # GitHub Actions：类型检查与单元测试
├── test/manifest.test.mjs     # 自动扫描并校验所有插件的 manifest、脚本、图标与 README
├── test-support/              # 官方 MIT 测试框架（harness.mjs 与 plugin-api）
├── types/                     # 官方 MIT 插件 API 类型定义（index.d.ts、files.d.ts）
├── package.json               # test / typecheck 脚本
└── tsconfig.json              # QuickJS 沙箱严格的 JS 类型检查配置
```

## 开发新插件

1. 在仓库根目录创建小写命名的插件文件夹（如 `my-plugin/`），包含：
   - `plugin.json`：遵循 Agent Plugins 规范，在 `extensions["sh.kettu"]` 下声明 `format: 1`、`api: 1`、`category`、`script`（`./sh.kettu/main.js`）、`permissions`、设置项、视图、工具等；所有标题与描述提供 `en` 和 `zh-CN`。
   - `sh.kettu/main.js`：顶部加 `// @ts-check`，单文件不超过 256 KiB，通过全局 `kettu` 调用宿主 API。
   - `README.md`：纯文本说明（不使用 Markdown 语法，供 Marketplace 详情页渲染）。
   - `assets/icon.png`（可选，上架建议）：256–1024 px 正方形不透明 RGB PNG，不超过 512 KiB。
2. 在 `test/<plugin-name>.test.mjs` 中使用 `node:test` 与 `test-support/load.mjs`（或 `test-support/harness.mjs`）编写单元测试。
3. 运行本地检查：
   ```bash
   npm run typecheck
   npm test
   ```
4. 在 Kettu 中验证：对插件目录执行 `marketplace_check`，或在 **Marketplace › Installed › Plugins › Add plugin** 中选择本地目录加载试跑。
5. 发布：在 Kettu 中打开 **Marketplace › Publish**，从本 GitHub 仓库或本地目录发布。

## 参考文档

- [Kettu 插件开发文档](https://www.kettu.sh/docs/plugins)
- [Kettu 官方插件仓库](https://github.com/KettuAI/plugins)

## License

MIT — 见 [LICENSE](./LICENSE)。`types/` 与 `test-support/` 同步自 Kettu 官方 MIT 许可定义与测试框架。
