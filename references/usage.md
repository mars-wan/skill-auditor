# Skill Auditor 使用指南

## 多语言支持

skill-auditor 现在支持以下编程语言：
- Python
- JavaScript/TypeScript
- Go（基础支持）
- Rust（基础支持）

## 内置插件

### Bandit Patterns (Python)
- 来源：Bandit Python 安全扫描工具
- 覆盖：Python 特定的安全问题

### ESLint Security Patterns (JS/TS)
- 来源：ESLint 安全规则
- 覆盖：JavaScript/TypeScript 安全问题

### Semgrep Common Patterns（通用）
- 来源：Semgrep 社区规则
- 覆盖：多语言通用安全模式

## 自动语言检测

工具会根据文件扩展名或内容特征自动选择合适的分析器：
- .py → Python 分析器
- .js, .jsx, .ts, .tsx → JavaScript/TypeScript 分析器
- .go → Go 分析器
- .rs → Rust 分析器
- 其他 → 通用分析器

## SKILL.md 解析增强

现在可以正确解析 SKILL.md 文件的 YAML frontmatter：
- 提取 skill name
- 提取 description
- 分析整个文档内容
