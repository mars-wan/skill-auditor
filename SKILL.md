---
name: skill-auditor
description: 审计和分析其他 Skill 的功能与安全性的元技能。输入一个 Skill 的源代码或定义文档，输出该 Skill 的功能解读、安全风险报告和 License 审核。支持多语言（Python、JavaScript/TypeScript、Go、Rust），内置静态分析插件（Bandit、ESLint 模式），支持 SKILL.md 解析和 License 检测，提供人友好的文本报告和结构化的 JSON 审计报告。新增 SQL 注入检测、XSS 检测、路径遍历检测、智能功能描述、快速摘要、风险排序等功能。
license: MIT License
---

# Skill Auditor - Skill 审计元技能

这是一个用于审计其他 Skill 功能、安全性和 License 的元技能，支持多语言、内置静态分析插件和 License 审核。

## 功能概述

Skill Auditor 接收目标 Skill 的源代码或定义文档，执行三个阶段的分析：
1. **语义分析与功能描述** - 智能生成自然的 Skill 功能解读
2. **混合模式安全扫描** - 结合静态代码扫描和语义风险研判
3. **License 审核** - 检测和分析 Skill 的许可证信息及使用限制

## 主要特性

### 多语言支持
- Python
- JavaScript/TypeScript
- Go（基础支持）
- Rust（基础支持）
- 自动语言检测（根据文件扩展名或内容）

### 内置静态分析插件
- **Bandit Patterns** - Python 安全扫描（灵感来自 Bandit）
- **ESLint Security Patterns** - JavaScript/TypeScript 安全扫描（灵感来自 ESLint）
- **通用模式** - 适用于所有语言的基础安全检测

### SKILL.md 增强解析
- 正确解析 YAML frontmatter
- 自动提取 skill name、description 和 license
- 支持 markdown 文档分析

### 智能功能描述
- 智能分析代码特征，生成自然的功能描述
- 自动识别功能类型（文件处理、网络通信、数据处理、加密认证、UI、PDF 处理、图像处理等）
- 识别用途提示（测试、工具、辅助功能等）

### 快速摘要功能
- 在报告开头提供一目了然的快速摘要
- 包含 Skill 名称、语言、风险等级、License 状态

### 增强的安全检测
- **SQL 注入检测**: 检测字符串拼接、format/f-string 构建 SQL 查询
- **XSS 跨站脚本检测**: 检测 innerHTML、dangerouslySetInnerHTML、document.write、jQuery html()
- **路径遍历检测**: 检测 `../` 或 `..\` 模式
- **硬编码凭据检测**: API Key、密码、Token
- **危险系统调用检测**: eval、exec、os.system、subprocess
- **敏感目录访问检测**: ~/.ssh、/etc/passwd 等
- **不安全网络请求检测**: 禁用 SSL 验证等

### 风险排序
- 按严重程度排序发现项（Critical → High → Medium → Low → Info）
- 最严重的问题优先显示

### 人友好的报告格式
- 美观的文本报告（带边框和 Emoji）
- 清晰的彩色标识（🔴 Critical、🟠 High、🟡 Medium、🟢 Low、⚪ Info）
- 结构化 JSON 输出（机器友好）
- 支持多种输出格式（text、json、both）

### License 审核
- **多源检测**: 从 LICENSE 文件、SKILL.md frontmatter、代码注释中检测 License
- **支持的 License 类型**: Apache 2.0、MIT、GPL、LGPL、BSD、MPL、Creative Commons、Proprietary 等
- **限制提醒**: 自动识别并提醒 License 的使用限制
- **许可证分类**: Permissive、Copyleft、Weak Copyleft、Proprietary、Unknown

## 使用方式

### 作为 Python 脚本使用

```bash
# 直接传入代码字符串
python3 scripts/skill_auditor.py "def my_skill(): ..."

# 从文件读取
python3 scripts/skill_auditor.py --file path/to/skill.py

# 从文件读取并强制指定语言
python3 scripts/skill_auditor.py --file path/to/skill.js --language javascript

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

## 检测维度

### 隐私泄露风险
- 硬编码的 API Key/Password
- 访问敏感目录（~/.ssh, /etc/ 等）
- 在日志中明文打印敏感信息

### 系统故障/完整性风险
- 危险的系统调用（os.system, eval, exec 等）
- 文件删除操作
- 潜在的无限循环
- 使用不安全的序列化（pickle 等）

### 财产损失/资源滥用风险
- 不安全的网络请求
- 禁用 SSL 证书验证
- 使用危险的 Node.js 模块

### License 合规风险
- 未声明 License
- Copyleft 许可证的开源要求
- 专有软件的使用限制
- License 条款的遵守提醒

## 支持的 License 类型

| License 类型 | 分类 | 风险等级 | 主要限制 |
|-------------|------|---------|---------|
| MIT | Permissive | Low | 需保留许可证声明 |
| Apache 2.0 | Permissive | Low | 需声明修改、保留许可证 |
| BSD | Permissive | Low | 需保留许可证声明 |
| LGPL | Weak Copyleft | Medium | 修改需开源 |
| MPL | Weak Copyleft | Medium | 修改文件需开源 |
| GPL | Copyleft | High | 衍生作品必须开源 |
| Creative Commons | Creative Commons | Medium | 取决于具体版本 |
| Proprietary | Proprietary | Medium | 使用受限 |
| Unknown/No License | Unknown | High | 法律风险 |

## 输出格式

### 人友好的文本报告

默认输出美观的文本报告，包含边框和 Emoji：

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

### 结构化 JSON 输出

审计结果同时返回完整的结构化 JSON：

```json
{
  "skill_name": "目标Skill名称",
  "detected_language": "python",
  "functionality_description": "中文功能描述",
  "overall_risk_score": 0.0,
  "risk_level": "Low/Medium/High/Critical",
  "quick_summary": {
    "name": "目标Skill名称",
    "language": "python",
    "functionality": "中文功能描述",
    "risk_level": "Low",
    "risk_score": 0.0,
    "has_license": true,
    "license_type": "Permissive"
  },
  "license_info": {
    "name": "Apache License 2.0",
    "type": "Permissive",
    "restrictions": [
      "需要包含许可证声明",
      "需要声明对原始代码的修改"
    ]
  },
  "findings": [
    {
      "id": "find_001",
      "category": "License",
      "severity": "Info",
      "description": "检测到许可证: Apache License 2.0 (Permissive)",
      "location": "License declaration",
      "recommendation": "许可证类型: Permissive",
      "source": "license"
    }
  ]
}
```

## 目录结构

```
skill-auditor/
├── SKILL.md                    # 主文档
├── scripts/
│   └── skill_auditor.py        # 核心审计脚本（包含 License 审核）
├── assets/
│   └── plugins/                # 内置静态分析插件
│       ├── bandit-patterns.json
│       ├── eslint-security-patterns.json
│       └── README.md
└── references/
    └── usage.md                # 详细使用指南
```

## 自身安全性保证

- 只读取和分析文本，不执行目标代码
- 不导入未知的目标模块
- 所有分析在内存中完成
- 插件配置内置，无需外部下载
- License 分析只读不修改
