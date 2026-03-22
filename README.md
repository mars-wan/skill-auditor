# Skill Auditor

一个用于审计其他 Skill 功能、安全性和 License 的元技能，支持多语言、内置静态分析插件和 License 审核。

## 功能特性

- 🚀 **多语言支持** - Python、JavaScript/TypeScript、Go、Rust
- 🔍 **智能功能描述** - 自然流畅的功能描述生成
- 📋 **快速摘要** - 一目了然的信息汇总
- 🛡️ **增强安全检测** - SQL 注入、XSS、路径遍历等
- 📊 **风险排序** - 按严重程度优先显示
- 📝 **人友好报告** - 美观的文本 + 结构化 JSON
- 📜 **License 审核** - 多源检测 + 限制提醒

## 安装

无需安装，直接使用 Python 3 运行即可。

```bash
# 克隆仓库
git clone <repository-url>
cd skill-auditor
```

## 使用方式

### 作为 Python 脚本使用

```bash
# 从文件读取
python3 scripts/skill_auditor.py --file path/to/skill.py

# 指定输出格式（text/json/both，默认 both）
python3 scripts/skill_auditor.py --file path/to/skill.py --format text

# 输出到文件
python3 scripts/skill_auditor.py --file path/to/skill.py --output report.json

# 审计 SKILL.md 文件（会自动检测同目录下的 LICENSE 文件）
python3 scripts/skill_auditor.py --file path/to/SKILL.md
```

### 在代码中使用

```python
from scripts.skill_auditor import SkillAuditor

auditor = SkillAuditor()
report = auditor.audit(skill_code, file_path="path/to/skill.py")
print(report)
```

## 输出示例

### 人友好的文本报告

```
╔======================================================================╗
║               SKILL 审计报告                                           ║
╚======================================================================╝

📋 快速摘要
----------------------------------------
  名称: pdf
  语言: markdown
  风险等级: Medium (4/10)
  许可证: 有 (Proprietary)

📝 功能描述
----------------------------------------
  This is a guide for PDF processing...

📜 许可证信息
----------------------------------------
  类型: Proprietary
  许可类型: Proprietary
  限制: 专有软件，使用受限; 可能需要获得授权

⚠️  风险发现
----------------------------------------

1. 🟡 [Medium] License
   描述: 许可证限制: 专有软件，使用受限
   位置: License terms
   建议: 请确保遵守许可证的所有限制条款

======================================================================
```

## 检测维度

### Web 安全风险
- **SQL 注入**: 字符串拼接、format/f-string 构建 SQL 查询
- **XSS 跨站脚本**: innerHTML、dangerouslySetInnerHTML、document.write、jQuery html()
- **路径遍历**: `../` 或 `..\` 模式

### 隐私泄露风险
- 硬编码的 API Key/Password
- 访问敏感目录（~/.ssh, /etc/ 等）
- 在日志中明文打印敏感信息

### 系统故障/完整性风险
- 危险的系统调用（os.system, eval, exec 等）
- 文件删除操作
- 潜在的无限循环
- 使用不安全的序列化（pickle 等）

### License 合规风险
- 未声明 License
- Copyleft 许可证的开源要求
- 专有软件的使用限制
- License 条款的遵守提醒

## 支持的 License 类型

| License 类型 | 分类 | 风险等级 |
|-------------|------|---------|
| MIT | Permissive | Low |
| Apache 2.0 | Permissive | Low |
| BSD | Permissive | Low |
| LGPL | Weak Copyleft | Medium |
| MPL | Weak Copyleft | Medium |
| GPL | Copyleft | High |
| Creative Commons | Creative Commons | Medium |
| Proprietary | Proprietary | Medium |
| Unknown/No License | Unknown | High |

## 目录结构

```
skill-auditor/
├── README.md                   # 本文件
├── SKILL.md                    # Skill 定义文档
├── LICENSE.txt                 # MIT 许可证
├── scripts/
│   └── skill_auditor.py        # 核心审计脚本
├── assets/
│   └── plugins/                # 内置静态分析插件
│       ├── bandit-patterns.json
│       ├── eslint-security-patterns.json
│       └── README.md
└── references/
    └── usage.md                # 详细使用指南
```

## 自身安全性

- ✅ 只读取和分析文本，不执行目标代码
- ✅ 不导入未知的目标模块
- ✅ 所有分析在内存中完成
- ✅ 插件配置内置，无需外部下载
- ✅ License 分析只读不修改

## 许可证

MIT License - 详见 [LICENSE.txt](LICENSE.txt)

## 贡献

欢迎提交 Issue 和 Pull Request！

## 致谢

- 静态分析模式灵感来自 [Bandit](https://github.com/PyCQA/bandit) 和 [ESLint Security Rules](https://github.com/nodesecurity/eslint-plugin-security)
