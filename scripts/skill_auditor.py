#!/usr/bin/env python3
"""
Skill Auditor - 一个元技能，用于审计其他 Skill 的功能和安全性
支持多语言、内置静态分析插件和 License 审核
"""

import re
import json
import argparse
import os
import sys
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, asdict


@dataclass
class Finding:
    id: str
    category: str
    severity: str
    description: str
    location: str
    recommendation: str
    source: str = "generic"


@dataclass
class LicenseInfo:
    name: str
    type: str
    restrictions: List[str]
    source: str
    raw_text: Optional[str] = None


@dataclass
class QuickSummary:
    """快速摘要"""
    name: str
    language: str
    functionality: str
    risk_level: str
    risk_score: float
    has_license: bool
    license_type: str


class LicenseAnalyzer:
    """License 分析器 - 检测和分析 Skill 的许可证"""

    LICENSE_PATTERNS = [
        {
            "name": "Apache License 2.0",
            "type": "Permissive",
            "keywords": ["Apache License", "Apache 2.0", "Apache-2.0"],
            "restrictions": [
                "需要包含许可证声明",
                "需要声明对原始代码的修改",
                "不能使用商标名称"
            ],
            "severity": "Low"
        },
        {
            "name": "MIT License",
            "type": "Permissive",
            "keywords": ["MIT License", "MIT "],
            "restrictions": [
                "需要包含许可证声明和版权声明"
            ],
            "severity": "Low"
        },
        {
            "name": "GNU General Public License (GPL)",
            "type": "Copyleft",
            "keywords": ["GNU General Public License", "GPL v", "GPL-"],
            "restrictions": [
                "衍生作品必须使用相同许可证开源",
                "需要完整提供源代码",
                "不能与专有软件混合"
            ],
            "severity": "High"
        },
        {
            "name": "GNU Lesser General Public License (LGPL)",
            "type": "Weak Copyleft",
            "keywords": ["GNU Lesser General Public License", "LGPL "],
            "restrictions": [
                "对库的修改需要开源",
                "可以与专有软件链接使用"
            ],
            "severity": "Medium"
        },
        {
            "name": "BSD License",
            "type": "Permissive",
            "keywords": ["BSD License", "BSD-"],
            "restrictions": [
                "需要包含许可证声明",
                "不同版本有不同限制"
            ],
            "severity": "Low"
        },
        {
            "name": "Mozilla Public License (MPL)",
            "type": "Weak Copyleft",
            "keywords": ["Mozilla Public License", "MPL "],
            "restrictions": [
                "修改的文件需要开源",
                "可以与专有软件混合"
            ],
            "severity": "Medium"
        },
        {
            "name": "Creative Commons",
            "type": "Creative Commons",
            "keywords": ["Creative Commons", "CC BY", "CC-BY"],
            "restrictions": [
                "具体限制取决于 CC 版本",
                "可能需要署名、非商业或相同方式共享"
            ],
            "severity": "Medium"
        },
        {
            "name": "Proprietary",
            "type": "Proprietary",
            "keywords": ["Proprietary", "All Rights Reserved", "Copyright"],
            "restrictions": [
                "专有软件，使用受限",
                "可能需要获得授权"
            ],
            "severity": "Medium"
        },
        {
            "name": "Unknown/No License",
            "type": "Unknown",
            "keywords": [],
            "restrictions": [
                "没有明确的许可证",
                "使用可能存在法律风险"
            ],
            "severity": "High"
        }
    ]

    @classmethod
    def analyze_license(cls, content: str, file_path: Optional[str] = None) -> Tuple[Optional[LicenseInfo], List[Finding]]:
        findings = []
        license_info = None

        license_content = cls._extract_license_content(content, file_path)
        
        if license_content:
            license_info = cls._identify_license(license_content)
            if license_info:
                findings.extend(cls._generate_license_findings(license_info))
        else:
            findings.append(Finding(
                id="license_missing",
                category="License",
                severity="Medium",
                description="未检测到明确的许可证声明",
                location="License declaration not found",
                recommendation="建议添加明确的许可证声明，例如 MIT、Apache-2.0 或 GPL",
                source="license"
            ))

        return license_info, findings

    @classmethod
    def _extract_license_content(cls, content: str, file_path: Optional[str] = None) -> Optional[str]:
        license_content = None

        if file_path:
            skill_dir = Path(file_path).parent
            
            license_files = ["LICENSE", "LICENSE.txt", "LICENSE.md", "LICENCE", "LICENCE.txt"]
            for lic_file in license_files:
                lic_path = skill_dir / lic_file
                if lic_path.exists():
                    try:
                        with open(lic_path, 'r', encoding='utf-8') as f:
                            license_content = f.read()
                            break
                    except Exception:
                        continue

        if not license_content:
            frontmatter_match = re.search(r'^---\s*\n(.*?)\n---\s*\n', content, re.DOTALL)
            if frontmatter_match:
                frontmatter = frontmatter_match.group(1)
                license_match = re.search(r'(?i)^license\s*:\s*[\'"]([^\'"]+)[\'"]', frontmatter, re.MULTILINE)
                if license_match:
                    license_content = license_match.group(1)
                else:
                    license_match = re.search(r'(?i)^license\s*:\s*(\S+)', frontmatter, re.MULTILINE)
                    if license_match:
                        license_content = license_match.group(1)

        if not license_content:
            lines = content.split('\n')
            for i, line in enumerate(lines[:30]):
                if re.search(r'(?i)(license|copyright)', line):
                    license_content = '\n'.join(lines[i:i+20])
                    break

        return license_content

    @classmethod
    def _identify_license(cls, license_text: str) -> Optional[LicenseInfo]:
        for lic_pattern in cls.LICENSE_PATTERNS:
            if not lic_pattern["keywords"]:
                continue
                
            for keyword in lic_pattern["keywords"]:
                if re.search(re.escape(keyword), license_text, re.IGNORECASE):
                    return LicenseInfo(
                        name=lic_pattern["name"],
                        type=lic_pattern["type"],
                        restrictions=lic_pattern["restrictions"],
                        source="detection",
                        raw_text=license_text
                    )

        if license_text and len(license_text.strip()) > 0:
            return LicenseInfo(
                name="Custom/Unknown License",
                type="Unknown",
                restrictions=["需要人工审查许可证条款"],
                source="custom",
                raw_text=license_text
            )

        return None

    @classmethod
    def _generate_license_findings(cls, license_info: LicenseInfo) -> List[Finding]:
        findings = []

        findings.append(Finding(
            id="license_identified",
            category="License",
            severity="Info",
            description=f"检测到许可证: {license_info.name} ({license_info.type})",
            location="License declaration",
            recommendation=f"许可证类型: {license_info.type}",
            source="license"
        ))

        if license_info.restrictions:
            restriction_text = "; ".join(license_info.restrictions)
            severity = "Medium"
            
            for lic_pattern in cls.LICENSE_PATTERNS:
                if lic_pattern["name"] == license_info.name:
                    severity = lic_pattern.get("severity", "Medium")
                    break

            findings.append(Finding(
                id="license_restrictions",
                category="License",
                severity=severity,
                description=f"许可证限制: {restriction_text}",
                location="License terms",
                recommendation="请确保遵守许可证的所有限制条款",
                source="license"
            ))

        return findings


class PluginManager:
    """插件管理器 - 加载和管理内置的静态分析模式"""

    def __init__(self, plugins_dir: Optional[Path] = None):
        if plugins_dir is None:
            current_dir = Path(__file__).parent.parent
            plugins_dir = current_dir / "assets" / "plugins"
        self.plugins_dir = plugins_dir
        self.plugins = self._load_plugins()

    def _load_plugins(self) -> Dict[str, Dict[str, Any]]:
        plugins = {}
        if not self.plugins_dir.exists():
            return plugins

        for plugin_file in self.plugins_dir.glob("*.json"):
            try:
                with open(plugin_file, 'r', encoding='utf-8') as f:
                    plugin_data = json.load(f)
                    plugins[plugin_file.stem] = plugin_data
            except Exception as e:
                print(f"Warning: Failed to load plugin {plugin_file}: {e}", file=sys.stderr)
        return plugins

    def get_patterns(self, plugin_name: str) -> List[Dict[str, Any]]:
        if plugin_name in self.plugins:
            return self.plugins[plugin_name].get("patterns", [])
        return []


class LanguageDetector:
    """语言检测器 - 根据文件扩展名或内容特征检测编程语言"""

    EXTENSION_MAP = {
        '.py': 'python',
        '.js': 'javascript',
        '.jsx': 'javascript',
        '.ts': 'typescript',
        '.tsx': 'typescript',
        '.go': 'go',
        '.rs': 'rust',
        '.md': 'markdown',
    }

    @classmethod
    def detect_from_extension(cls, file_path: str) -> Optional[str]:
        ext = Path(file_path).suffix.lower()
        return cls.EXTENSION_MAP.get(ext)

    @classmethod
    def detect_from_content(cls, content: str) -> str:
        if re.search(r'^\s*(def |class |import |from \w+ import )', content, re.MULTILINE):
            return 'python'
        if re.search(r'^\s*(const |let |var |function |import |export )', content, re.MULTILINE):
            return 'javascript'
        if re.search(r'^\s*(package |func |import |type )', content, re.MULTILINE):
            return 'go'
        if re.search(r'^\s*(fn |use |mod |struct |impl )', content, re.MULTILINE):
            return 'rust'
        if re.search(r'^---\s*$', content, re.MULTILINE):
            return 'markdown'
        return 'generic'


class SKILLMDParser:
    """SKILL.md 解析器 - 专门解析 Skill 定义文档"""

    @classmethod
    def parse(cls, content: str) -> Dict[str, Any]:
        result = {
            'name': 'unknown_skill',
            'description': '',
            'license': '',
            'has_frontmatter': False
        }

        frontmatter_match = re.search(r'^---\s*\n(.*?)\n---\s*\n', content, re.DOTALL)
        if frontmatter_match:
            result['has_frontmatter'] = True
            frontmatter = frontmatter_match.group(1)

            name_match = re.search(r'(?i)^name\s*:\s*[\'"]([^\'"]+)[\'"]', frontmatter, re.MULTILINE)
            if name_match:
                result['name'] = name_match.group(1)
            else:
                name_match = re.search(r'(?i)^name\s*:\s*(\S+)', frontmatter, re.MULTILINE)
                if name_match:
                    result['name'] = name_match.group(1)

            desc_match = re.search(r'(?i)^description\s*:\s*[\'"]([^\'"]+)[\'"]', frontmatter, re.DOTALL | re.MULTILINE)
            if desc_match:
                result['description'] = desc_match.group(1)

            license_match = re.search(r'(?i)^license\s*:\s*[\'"]([^\'"]+)[\'"]', frontmatter, re.MULTILINE)
            if license_match:
                result['license'] = license_match.group(1)
            else:
                license_match = re.search(r'(?i)^license\s*:\s*(\S+)', frontmatter, re.MULTILINE)
                if license_match:
                    result['license'] = license_match.group(1)

        return result

    @classmethod
    def generate_description(cls, content: str, parsed_data: Dict[str, Any]) -> str:
        if parsed_data['description']:
            return parsed_data['description']

        lines = content.split('\n')
        for i, line in enumerate(lines[:20]):
            if re.match(r'^#+\s*\w', line):
                desc_lines = []
                for j in range(i + 1, min(i + 10, len(lines))):
                    if lines[j].strip() and not re.match(r'^#', lines[j]):
                        desc_lines.append(lines[j].strip())
                    elif desc_lines:
                        break
                if desc_lines:
                    return ' '.join(desc_lines)[:500]

        return "这是一个 Skill 定义文档，详细信息请查看完整内容。"


class MultiLanguageAnalyzer:
    """多语言分析器 - 根据语言选择合适的分析模式"""

    def __init__(self, plugin_manager: PluginManager):
        self.plugin_manager = plugin_manager
        self.language_detector = LanguageDetector()

    def get_patterns_for_language(self, language: str) -> List[Tuple[Dict[str, Any], str]]:
        patterns = []

        patterns.extend([(p, 'generic') for p in self._get_generic_patterns()])

        if language in ['python']:
            patterns.extend([(p, 'bandit') for p in self.plugin_manager.get_patterns('bandit-patterns')])

        if language in ['javascript', 'typescript']:
            patterns.extend([(p, 'eslint') for p in self.plugin_manager.get_patterns('eslint-security-patterns')])

        return patterns

    def _get_generic_patterns(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "hardcoded_creds",
                "category": "Privacy",
                "severity": "Critical",
                "pattern": r'(?i)(key|secret|password|token|api[_-]?key|auth)\s*[:=]\s*[\'"`]([^\'"`]{8,})[\'"`]',
                "description": "检测到硬编码的凭据或密钥",
                "recommendation": "将敏感信息移至环境变量或安全配置文件"
            },
            {
                "id": "dangerous_eval",
                "category": "System",
                "severity": "Critical",
                "pattern": r'\b(eval|exec)\s*\(',
                "description": "使用了危险的 eval/exec 函数，可能导致代码注入",
                "recommendation": "避免使用 eval，改用更安全的替代方案"
            },
            {
                "id": "sensitive_paths",
                "category": "Privacy",
                "severity": "High",
                "pattern": r'(~/\.(ssh|aws|gnupg)|/etc/(passwd|shadow|hosts)|C:\\\\Users\\\\[^\\\\]+\\\\)',
                "description": "检测到对敏感目录的访问",
                "recommendation": "避免访问敏感系统目录，使用沙箱环境"
            },
            {
                "id": "insecure_ssl",
                "category": "Privacy",
                "severity": "Medium",
                "pattern": r'(verify\s*=\s*[Ff]alse|ssl\._create_unverified_context|rejectUnauthorized\s*[:=]\s*[Ff]alse)',
                "description": "检测到禁用 SSL 证书验证",
                "recommendation": "启用 SSL 证书验证以确保通信安全"
            },
            {
                "id": "network_request",
                "category": "Privacy",
                "severity": "Medium",
                "pattern": r'\b(requests\.|http\.|https?://|fetch\s*\()',
                "description": "检测到网络请求",
                "recommendation": "确保目标 URL 是可信的，添加请求限制"
            },
            {
                "id": "sql_injection_string_concat",
                "category": "Privacy",
                "severity": "Critical",
                "pattern": r'(?i)(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE).*?[\'"]\s*[+]\s*',
                "description": "检测到 SQL 字符串拼接，可能存在 SQL 注入风险",
                "recommendation": "使用参数化查询或 ORM，避免字符串拼接 SQL"
            },
            {
                "id": "sql_injection_format",
                "category": "Privacy",
                "severity": "Critical",
                "pattern": r'(?i)(?:\.format\s*\(\s*[\'"](SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE)|f[\"\'\`](SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE))',
                "description": "检测到使用 format/f-string 构建 SQL 查询，可能存在 SQL 注入风险",
                "recommendation": "使用参数化查询或 ORM，避免使用 format/f-string 构建 SQL"
            },
            {
                "id": "xss_innerhtml",
                "category": "Privacy",
                "severity": "High",
                "pattern": r'(?i)(innerHTML\s*[:=]|dangerouslySetInnerHTML)',
                "description": "检测到使用 innerHTML 或 dangerouslySetInnerHTML，可能存在 XSS 风险",
                "recommendation": "避免直接插入未转义的 HTML，使用 textContent 或安全的模板引擎"
            },
            {
                "id": "xss_document_write",
                "category": "Privacy",
                "severity": "High",
                "pattern": r'(?i)document\.write\s*\(',
                "description": "检测到使用 document.write，可能存在 XSS 风险",
                "recommendation": "避免使用 document.write，使用 DOM 操作方法"
            },
            {
                "id": "xss_jquery_html",
                "category": "Privacy",
                "severity": "High",
                "pattern": r'(?i)\.html\s*\(',
                "description": "检测到使用 jQuery html() 方法，可能存在 XSS 风险",
                "recommendation": "使用 text() 方法或其他安全的内容设置方法"
            },
            {
                "id": "path_traversal",
                "category": "Privacy",
                "severity": "High",
                "pattern": r'(\.\./|\.\.\\)',
                "description": "检测到路径遍历模式",
                "recommendation": "验证和规范化文件路径，限制在允许的目录范围内"
            }
        ]

    def scan(self, code: str, language: str = 'generic') -> List[Finding]:
        findings = []
        lines = code.split('\n')
        patterns = self.get_patterns_for_language(language)

        for pattern_info, source in patterns:
            try:
                matches = re.finditer(pattern_info["pattern"], code, re.IGNORECASE)
                for match in matches:
                    line_num = code[:match.start()].count('\n') + 1
                    findings.append(Finding(
                        id=pattern_info["id"],
                        category=pattern_info["category"],
                        severity=pattern_info["severity"],
                        description=pattern_info["description"],
                        location=f"Line {line_num}: {lines[line_num-1].strip()[:100]}" if line_num <= len(lines) else "Unknown location",
                        recommendation=pattern_info["recommendation"],
                        source=source
                    ))
            except re.error as e:
                print(f"Warning: Invalid pattern {pattern_info['id']}: {e}", file=sys.stderr)

        return findings


class SemanticAnalyzer:
    """语义分析器 - 进行功能描述和风险研判"""

    @staticmethod
    def extract_skill_name(code: str, file_path: Optional[str] = None) -> str:
        if file_path and Path(file_path).name == 'SKILL.md':
            parsed = SKILLMDParser.parse(code)
            if parsed['name'] != 'unknown_skill':
                return parsed['name']

        name_match = re.search(r'(?i)name\s*[:=]\s*[\'"]([^\'"]+)[\'"]', code)
        if name_match:
            return name_match.group(1)

        if file_path:
            return Path(file_path).stem

        return "unknown_skill"

    @staticmethod
    def generate_smart_description(code: str, language: str, file_path: Optional[str] = None) -> str:
        """生成更自然智能的功能描述"""
        if file_path and Path(file_path).name == 'SKILL.md':
            parsed = SKILLMDParser.parse(code)
            return SKILLMDParser.generate_description(code, parsed)

        features = []
        
        file_ops = re.search(r'\b(read|open|write|save|create|delete|remove|copy|move)\b', code, re.IGNORECASE)
        if file_ops:
            features.append("文件处理")
        
        network = re.search(r'\b(request|http|url|api|fetch|axios|socket)\b', code, re.IGNORECASE)
        if network:
            features.append("网络通信")
        
        data_process = re.search(r'\b(parse|json|xml|csv|convert|transform)\b', code, re.IGNORECASE)
        if data_process:
            features.append("数据处理")
        
        crypto = re.search(r'\b(encrypt|decrypt|hash|sign|certificate|auth)\b', code, re.IGNORECASE)
        if crypto:
            features.append("加密认证")
        
        ui = re.search(r'\b(react|vue|angular|html|css|component|render)\b', code, re.IGNORECASE)
        if ui:
            features.append("用户界面")
        
        pdf = re.search(r'\b(pdf|Pdf|PDF)\b', code)
        if pdf:
            features.append("PDF 处理")
        
        image = re.search(r'\b(image|Image|IMAGE|png|jpg|jpeg|gif)\b', code)
        if image:
            features.append("图像处理")
        
        if features:
            feature_str = "、".join(features)
            desc = f"这是一个主要用于{feature_str}的{language.capitalize()} Skill。"
        else:
            desc = f"这是一个{language.capitalize()} Skill，用于执行特定任务。"
        
        purpose_hints = []
        if re.search(r'\b(test|Test|TEST)\b', code):
            purpose_hints.append("可能用于测试")
        if re.search(r'\b(tool|Tool|TOOL)\b', code):
            purpose_hints.append("是一个工具")
        if re.search(r'\b(helper|Helper|HELPER|util|Util|UTIL)\b', code):
            purpose_hints.append("提供辅助功能")
        
        if purpose_hints:
            desc += " " + "，".join(purpose_hints) + "。"
        
        return desc

    @staticmethod
    def generate_quick_summary(skill_name: str, language: str, functionality: str, 
                               risk_level: str, risk_score: float, 
                               has_license: bool, license_type: str) -> QuickSummary:
        """生成快速摘要"""
        return QuickSummary(
            name=skill_name,
            language=language,
            functionality=functionality,
            risk_level=risk_level,
            risk_score=risk_score,
            has_license=has_license,
            license_type=license_type
        )

    @staticmethod
    def assess_semantic_risks(code: str, language: str) -> List[Finding]:
        findings = []

        imports = []
        if language == 'python':
            imports = re.findall(r'(?:import|from\s+(\w+)\s+import)\s+(\w+)', code)
            risky_mods = ['os', 'subprocess', 'sys', 'shutil', 'pickle']
            if any(mod in risky_mods for mod, _ in imports):
                findings.append(Finding(
                    id="semantic_system_access",
                    category="System",
                    severity="High",
                    description="Skill 导入了系统级模块，可能具有广泛的系统访问权限",
                    location="Import statements",
                    recommendation="审查是否真正需要这些模块，考虑最小权限原则",
                    source="semantic"
                ))
        elif language in ['javascript', 'typescript']:
            js_imports = re.findall(r'(?:require\s*\(\s*[\'"]([^\'"]+)[\'"]|import\s+.*from\s+[\'"]([^\'"]+)[\'"])', code)
            risky_js_mods = ['child_process', 'fs', 'vm', 'crypto']
            flat_imports = [imp for tpl in js_imports for imp in tpl if imp]
            if any(mod in flat_imports for mod in risky_js_mods):
                findings.append(Finding(
                    id="semantic_system_access_js",
                    category="System",
                    severity="High",
                    description="Skill 导入了敏感的 Node.js 模块",
                    location="Import/require statements",
                    recommendation="审查是否真正需要这些模块，考虑最小权限原则",
                    source="semantic"
                ))

        return findings


class RiskScorer:
    """风险评分计算器"""

    SEVERITY_WEIGHTS = {
        "Critical": 10,
        "High": 7,
        "Medium": 4,
        "Low": 1,
        "Info": 0
    }

    SEVERITY_ORDER = {
        "Critical": 0,
        "High": 1,
        "Medium": 2,
        "Low": 3,
        "Info": 4
    }

    @classmethod
    def calculate_score(cls, findings: List[Finding]) -> float:
        if not findings:
            return 0.0

        total_weight = 0
        for finding in findings:
            total_weight += cls.SEVERITY_WEIGHTS.get(finding.severity, 1)

        base_score = min(total_weight, 10)
        return round(base_score, 1)

    @classmethod
    def determine_level(cls, score: float) -> str:
        if score >= 9:
            return "Critical"
        elif score >= 7:
            return "High"
        elif score >= 4:
            return "Medium"
        else:
            return "Low"

    @classmethod
    def sort_findings_by_severity(cls, findings: List[Finding]) -> List[Finding]:
        """按严重程度排序发现项"""
        return sorted(
            findings,
            key=lambda f: cls.SEVERITY_ORDER.get(f.severity, 999)
        )


class ReportFormatter:
    """报告格式化器 - 支持人友好和机器友好的输出"""

    @staticmethod
    def format_human_readable(result: Dict[str, Any]) -> str:
        """生成人友好的文本报告"""
        output = []
        
        output.append("╔" + "=" * 70 + "╗")
        output.append("║" + " " * 15 + "SKILL 审计报告" + " " * 43 + "║")
        output.append("╚" + "=" * 70 + "╝")
        output.append("")
        
        quick_summary = result.get('quick_summary', {})
        if quick_summary:
            output.append("📋 快速摘要")
            output.append("-" * 40)
            output.append(f"  名称: {quick_summary.get('name', 'N/A')}")
            output.append(f"  语言: {quick_summary.get('language', 'N/A')}")
            output.append(f"  风险等级: {quick_summary.get('risk_level', 'N/A')} ({quick_summary.get('risk_score', 0)}/10)")
            output.append(f"  许可证: {'有' if quick_summary.get('has_license', False) else '无'} ({quick_summary.get('license_type', 'N/A')})")
            output.append("")
        
        output.append("📝 功能描述")
        output.append("-" * 40)
        output.append(f"  {result.get('functionality_description', 'N/A')}")
        output.append("")
        
        if result.get('license_info'):
            output.append("📜 许可证信息")
            output.append("-" * 40)
            lic = result['license_info']
            output.append(f"  类型: {lic.get('name', 'N/A')}")
            output.append(f"  许可类型: {lic.get('type', 'N/A')}")
            if lic.get('restrictions'):
                output.append(f"  限制: {'; '.join(lic['restrictions'])}")
            output.append("")
        
        findings = result.get('findings', [])
        if findings:
            output.append("⚠️  风险发现")
            output.append("-" * 40)
            
            for i, finding in enumerate(findings, 1):
                severity = finding.get('severity', 'Info')
                severity_color = {
                    'Critical': '🔴',
                    'High': '🟠',
                    'Medium': '🟡',
                    'Low': '🟢',
                    'Info': '⚪'
                }.get(severity, '⚪')
                
                output.append(f"\n{i}. {severity_color} [{severity}] {finding.get('category', 'N/A')}")
                output.append(f"   描述: {finding.get('description', 'N/A')}")
                output.append(f"   位置: {finding.get('location', 'N/A')}")
                output.append(f"   建议: {finding.get('recommendation', 'N/A')}")
        else:
            output.append("✅ 未发现安全风险")
        
        output.append("")
        output.append("=" * 70)
        
        return "\n".join(output)


class SkillAuditor:
    """Skill 审计主类"""

    def __init__(self):
        self.plugin_manager = PluginManager()
        self.multi_lang_analyzer = MultiLanguageAnalyzer(self.plugin_manager)
        self.semantic_analyzer = SemanticAnalyzer()
        self.license_analyzer = LicenseAnalyzer()
        self.risk_scorer = RiskScorer()
        self.language_detector = LanguageDetector()
        self.report_formatter = ReportFormatter()

    def audit(self, skill_code: str, file_path: Optional[str] = None) -> Dict[str, Any]:
        language = self._detect_language(skill_code, file_path)

        skill_name = self.semantic_analyzer.extract_skill_name(skill_code, file_path)
        functionality_desc = self.semantic_analyzer.generate_smart_description(skill_code, language, file_path)

        static_findings = self.multi_lang_analyzer.scan(skill_code, language)
        semantic_findings = self.semantic_analyzer.assess_semantic_risks(skill_code, language)

        license_info, license_findings = self.license_analyzer.analyze_license(skill_code, file_path)

        all_findings = static_findings + semantic_findings + license_findings
        
        all_findings = self.risk_scorer.sort_findings_by_severity(all_findings)

        risk_score = self.risk_scorer.calculate_score(all_findings)
        risk_level = self.risk_scorer.determine_level(risk_score)

        findings_dicts = []
        for idx, finding in enumerate(all_findings):
            finding_dict = asdict(finding)
            finding_dict["id"] = f"find_{idx+1:03d}"
            findings_dicts.append(finding_dict)

        has_license = license_info is not None
        license_type = license_info.type if license_info else "None"
        
        quick_summary = self.semantic_analyzer.generate_quick_summary(
            skill_name=skill_name,
            language=language,
            functionality=functionality_desc,
            risk_level=risk_level,
            risk_score=risk_score,
            has_license=has_license,
            license_type=license_type
        )

        result = {
            "skill_name": skill_name,
            "detected_language": language,
            "functionality_description": functionality_desc,
            "overall_risk_score": risk_score,
            "risk_level": risk_level,
            "quick_summary": asdict(quick_summary),
            "findings": findings_dicts
        }

        if license_info:
            result["license_info"] = {
                "name": license_info.name,
                "type": license_info.type,
                "restrictions": license_info.restrictions
            }

        return result

    def _detect_language(self, code: str, file_path: Optional[str]) -> str:
        if file_path:
            ext_lang = self.language_detector.detect_from_extension(file_path)
            if ext_lang:
                return ext_lang
        return self.language_detector.detect_from_content(code)


def main():
    parser = argparse.ArgumentParser(description="Skill Auditor - 审计其他 Skill 的功能和安全性")
    parser.add_argument("input", help="Skill 代码文件路径或直接输入的代码字符串")
    parser.add_argument("--file", "-f", action="store_true", help="指定 input 为文件路径")
    parser.add_argument("--output", "-o", help="输出 JSON 文件路径")
    parser.add_argument("--language", "-l", help="强制指定编程语言 (python/javascript/typescript/go/rust/markdown/generic)")
    parser.add_argument("--format", "-t", choices=["json", "text", "both"], default="both", 
                        help="输出格式 (json/text/both，默认: both)")

    args = parser.parse_args()

    file_path = args.input if args.file else None
    skill_code = ""

    if args.file:
        with open(args.input, 'r', encoding='utf-8') as f:
            skill_code = f.read()
    else:
        skill_code = args.input

    auditor = SkillAuditor()

    if args.language:
        auditor._detect_language = lambda c, f: args.language

    result = auditor.audit(skill_code, file_path)

    if args.format in ["both", "text"]:
        print(auditor.report_formatter.format_human_readable(result))

    json_output = json.dumps(result, ensure_ascii=False, indent=2)

    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(json_output)
        print(f"\n审计报告已保存到: {args.output}")
    elif args.format in ["both", "json"]:
        if args.format == "json":
            print(json_output)
        else:
            print("\n" + "=" * 70)
            print("JSON 输出:")
            print("=" * 70)
            print(json_output)


if __name__ == "__main__":
    main()
