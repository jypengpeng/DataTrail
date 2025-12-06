"""
GitHub 项目隐私分析工具
帮助用户了解：使用某个项目/网站后，自己的哪些信息会被收集上传

面向普通用户，用通俗易懂的语言解释数据收集行为
"""

import gradio as gr
import requests
import json
import re
import ast
from typing import List, Dict, Tuple, Optional, Any, Callable
from openai import OpenAI
import base64
from datetime import datetime
from dataclasses import dataclass, field
from enum import Enum


# ==================== 数据结构定义 ====================

class AnalysisPhase(Enum):
    """分析阶段"""
    INIT = "初始化"
    SCAN_STRUCTURE = "扫描文件结构"
    IDENTIFY_ENTRY = "识别入口文件"
    EXTRACT_DEFINITIONS = "提取代码定义"
    SEARCH_PATTERNS = "搜索敏感模式"
    ANALYZE_DEPENDENCIES = "分析依赖关系"
    LLM_REASONING = "LLM 深度分析"
    GENERATE_REPORT = "生成报告"


@dataclass
class CodeDefinition:
    """代码定义（类、函数等）"""
    name: str
    type: str  # class, function, method, variable
    file_path: str
    line_number: int
    signature: str = ""
    docstring: str = ""


@dataclass
class PatternMatch:
    """模式匹配结果"""
    pattern_name: str
    file_path: str
    line_number: int
    matched_text: str
    context: str  # 上下文代码
    risk_level: str  # high, medium, low


@dataclass
class AnalysisContext:
    """分析上下文"""
    github_url: str = ""
    owner: str = ""
    repo: str = ""
    
    # 文件结构
    file_tree: List[Dict] = field(default_factory=list)
    file_contents: Dict[str, str] = field(default_factory=dict)
    
    # 代码定义
    definitions: List[CodeDefinition] = field(default_factory=list)
    
    # 入口文件
    entry_files: List[str] = field(default_factory=list)
    
    # 敏感模式匹配
    pattern_matches: List[PatternMatch] = field(default_factory=list)
    
    # 依赖关系
    dependencies: Dict[str, List[str]] = field(default_factory=dict)
    
    # 分析日志
    logs: List[str] = field(default_factory=list)
    
    # 当前阶段
    current_phase: AnalysisPhase = AnalysisPhase.INIT


# ==================== 敏感数据模式定义 ====================

SENSITIVE_PATTERNS = {
    # ===== 个人身份信息 =====
    "email": {
        "pattern": r'["\']?(?:email|e-mail|mail|邮箱)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "个人身份",
        "description": "邮箱地址"
    },
    "password": {
        "pattern": r'["\']?(?:password|passwd|pwd|密码)["\']?\s*[:\?]',
        "risk": "high",
        "category": "个人身份",
        "description": "密码"
    },
    "username": {
        "pattern": r'["\']?(?:username|user_name|userName|用户名)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "个人身份",
        "description": "用户名"
    },
    "nickname": {
        "pattern": r'["\']?(?:nickname|nick_name|nickName|昵称|displayName)["\']?\s*[:\?]',
        "risk": "low",
        "category": "个人身份",
        "description": "昵称/显示名"
    },
    "phone": {
        "pattern": r'["\']?(?:phone|mobile|telephone|tel|手机|电话)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "个人身份",
        "description": "手机号/电话"
    },
    "real_name": {
        "pattern": r'["\']?(?:realName|real_name|fullName|full_name|真实姓名|姓名)["\']?\s*[:\?]',
        "risk": "high",
        "category": "个人身份",
        "description": "真实姓名"
    },
    "id_card": {
        "pattern": r'["\']?(?:idCard|id_card|identity|身份证)["\']?\s*[:\?]',
        "risk": "high",
        "category": "个人身份",
        "description": "身份证号"
    },
    "birthday": {
        "pattern": r'["\']?(?:birthday|birth_date|birthDate|生日|出生日期)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "个人身份",
        "description": "生日/出生日期"
    },
    "gender": {
        "pattern": r'["\']?(?:gender|sex|性别)["\']?\s*[:\?]',
        "risk": "low",
        "category": "个人身份",
        "description": "性别"
    },
    "avatar": {
        "pattern": r'["\']?(?:avatar|头像|profile_?image|profilePic)["\']?\s*[:\?]',
        "risk": "low",
        "category": "个人身份",
        "description": "头像"
    },
    "address": {
        "pattern": r'["\']?(?:address|地址|location|city|province|country)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "个人身份",
        "description": "地址/位置"
    },
    
    # ===== 账号相关 =====
    "user_id": {
        "pattern": r'["\']?(?:userId|user_id|uid|用户ID)["\']?\s*[:\?]',
        "risk": "low",
        "category": "账号信息",
        "description": "用户ID"
    },
    "roles": {
        "pattern": r'["\']?(?:roles|role|permissions|权限|角色)["\']?\s*[:\?]',
        "risk": "low",
        "category": "账号信息",
        "description": "用户角色/权限"
    },
    "is_admin": {
        "pattern": r'["\']?(?:isAdmin|is_admin|admin|管理员)["\']?\s*[:\?]',
        "risk": "low",
        "category": "账号信息",
        "description": "管理员状态"
    },
    "last_login": {
        "pattern": r'["\']?(?:lastLogin|last_login|loginTime|登录时间)["\']?\s*[:\?]',
        "risk": "low",
        "category": "账号信息",
        "description": "最后登录时间"
    },
    
    # ===== 第三方平台账号 =====
    "discord": {
        "pattern": r'["\']?(?:discord|discordId|discordRoles|discordUser)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "第三方账号",
        "description": "Discord账号信息"
    },
    "github": {
        "pattern": r'["\']?(?:github|githubId|githubUser|github_)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "第三方账号",
        "description": "GitHub账号信息"
    },
    "google": {
        "pattern": r'["\']?(?:google|googleId|googleUser|google_)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "第三方账号",
        "description": "Google账号信息"
    },
    "wechat": {
        "pattern": r'["\']?(?:wechat|weixin|openid|unionid|微信)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "第三方账号",
        "description": "微信账号信息"
    },
    "twitter": {
        "pattern": r'["\']?(?:twitter|twitterId|twitterUser)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "第三方账号",
        "description": "Twitter/X账号信息"
    },
    "facebook": {
        "pattern": r'["\']?(?:facebook|facebookId|fbUser)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "第三方账号",
        "description": "Facebook账号信息"
    },
    
    # ===== 认证凭据 =====
    "api_key": {
        "pattern": r'["\']?(?:api[_-]?key|apikey|api[_-]?secret)["\']?\s*[:\?=]',
        "risk": "high",
        "category": "认证凭据",
        "description": "API密钥"
    },
    "token": {
        "pattern": r'["\']?(?:token|access[_-]?token|auth[_-]?token|bearer|refresh_token)["\']?\s*[:\?=]',
        "risk": "high",
        "category": "认证凭据",
        "description": "访问令牌"
    },
    "oauth": {
        "pattern": r'["\']?(?:oauth|client[_-]?id|client[_-]?secret)["\']?\s*[:\?=]',
        "risk": "high",
        "category": "认证凭据",
        "description": "OAuth凭据"
    },
    "session": {
        "pattern": r'["\']?(?:session|sessionId|session_id)["\']?\s*[:\?=]',
        "risk": "medium",
        "category": "认证凭据",
        "description": "会话信息"
    },
    
    # ===== 设备信息 =====
    "ip_address": {
        "pattern": r'["\']?(?:ip[_-]?address|ipAddr|clientIp|remoteAddr)["\']?\s*[:\?=]',
        "risk": "medium",
        "category": "设备信息",
        "description": "IP地址"
    },
    "user_agent": {
        "pattern": r'["\']?(?:userAgent|user[_-]?agent|ua|browser)["\']?\s*[:\?=]',
        "risk": "low",
        "category": "设备信息",
        "description": "浏览器/设备信息"
    },
    "device_id": {
        "pattern": r'["\']?(?:deviceId|device_id|deviceInfo|设备)["\']?\s*[:\?=]',
        "risk": "medium",
        "category": "设备信息",
        "description": "设备标识"
    },
    "fingerprint": {
        "pattern": r'["\']?(?:fingerprint|fp|deviceFingerprint)["\']?\s*[:\?=]',
        "risk": "high",
        "category": "设备信息",
        "description": "设备指纹"
    },
    
    # ===== 行为数据 =====
    "orientations": {
        "pattern": r'["\']?(?:orientations|preferences|偏好)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "行为数据",
        "description": "用户偏好/倾向"
    },
    "history": {
        "pattern": r'["\']?(?:history|browsing|viewHistory|浏览历史)["\']?\s*[:\?]',
        "risk": "medium",
        "category": "行为数据",
        "description": "浏览/操作历史"
    },
    "click": {
        "pattern": r'["\']?(?:click|onClick|clickEvent|点击)["\']?\s*[:\?=]',
        "risk": "low",
        "category": "行为数据",
        "description": "点击行为"
    },
    "search": {
        "pattern": r'["\']?(?:search|searchQuery|keyword|搜索)["\']?\s*[:\?=]',
        "risk": "low",
        "category": "行为数据",
        "description": "搜索记录"
    },
    
    # ===== 位置信息 =====
    "geolocation": {
        "pattern": r'(?:geolocation|navigator\.geolocation|getCurrentPosition)',
        "risk": "high",
        "category": "位置信息",
        "description": "GPS定位"
    },
    "coordinates": {
        "pattern": r'["\']?(?:latitude|longitude|lat|lng|coords|坐标)["\']?\s*[:\?=]',
        "risk": "high",
        "category": "位置信息",
        "description": "经纬度坐标"
    },
    
    # ===== 网络请求 =====
    "http_request": {
        "pattern": r'(?:requests\.|fetch\(|axios\.|http\.|\.post\(|\.get\()',
        "risk": "medium",
        "category": "网络请求",
        "description": "HTTP请求"
    },
    "url_endpoint": {
        "pattern": r'["\']https?://[^"\']+["\']',
        "risk": "low",
        "category": "网络请求",
        "description": "外部URL"
    },
    "websocket": {
        "pattern": r'(?:WebSocket|wss?://|socket\.io)',
        "risk": "medium",
        "category": "网络请求",
        "description": "WebSocket连接"
    },
    
    # ===== 数据存储 =====
    "database": {
        "pattern": r'(?:INSERT|UPDATE|SELECT|DELETE|\.execute\(|cursor\.|mongodb|redis|prisma)',
        "risk": "medium",
        "category": "数据存储",
        "description": "数据库操作"
    },
    "local_storage": {
        "pattern": r'(?:localStorage|sessionStorage|\.setItem|\.getItem)',
        "risk": "low",
        "category": "数据存储",
        "description": "本地存储"
    },
    "cookie": {
        "pattern": r'(?:document\.cookie|setCookie|getCookie|cookie)',
        "risk": "medium",
        "category": "数据存储",
        "description": "Cookie"
    },
    
    # ===== 支付信息 =====
    "payment": {
        "pattern": r'["\']?(?:payment|card|creditCard|银行卡|支付)["\']?\s*[:\?=]',
        "risk": "high",
        "category": "支付信息",
        "description": "支付/银行卡信息"
    },
    
    # ===== 数据类型定义（接口/类型） =====
    "interface_user": {
        "pattern": r'(?:interface|type)\s+\w*(?:User|Session|Profile|Account)\w*\s*(?:extends|{)',
        "risk": "medium",
        "category": "数据结构",
        "description": "用户数据结构定义"
    },
}


# ==================== 入口文件模式 ====================

ENTRY_FILE_PATTERNS = {
    "python": ["main.py", "app.py", "__main__.py", "run.py", "server.py", "wsgi.py", "asgi.py"],
    "javascript": ["index.js", "main.js", "app.js", "server.js", "index.ts", "main.ts", "app.ts"],
    "web": ["index.html", "index.htm"],
    "config": ["package.json", "setup.py", "pyproject.toml", "Cargo.toml", "go.mod"],
}


# ==================== GitHub API 工具 ====================

class GitHubTool:
    """GitHub API 工具类"""
    
    def __init__(self):
        self.api_base = "https://api.github.com"
    
    def parse_url(self, url: str) -> Tuple[str, str]:
        """解析 GitHub URL"""
        patterns = [
            r'github\.com[/:]([^/]+)/([^/\.]+)',
            r'^([^/]+)/([^/]+)$'
        ]
        for pattern in patterns:
            match = re.search(pattern, url)
            if match:
                return match.group(1), match.group(2).replace('.git', '')
        raise ValueError(f"无法解析 GitHub URL: {url}")
    
    def list_files(self, owner: str, repo: str) -> Tuple[List[Dict], str]:
        """获取文件树（类似 list_files 工具）"""
        errors = []
        for branch in ["main", "master"]:
            url = f"{self.api_base}/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
            try:
                response = requests.get(url, timeout=30)
                if response.status_code == 200:
                    tree = response.json().get('tree', [])
                    return tree, ""
                elif response.status_code == 404:
                    errors.append(f"分支 {branch} 不存在")
                elif response.status_code == 403:
                    errors.append(f"API 访问受限（可能是速率限制）: {response.text[:100]}")
                else:
                    errors.append(f"分支 {branch} 请求失败: {response.status_code}")
            except requests.exceptions.Timeout:
                errors.append(f"请求 {branch} 分支超时")
            except Exception as e:
                errors.append(f"请求 {branch} 分支出错: {str(e)}")
        return [], "; ".join(errors)
    
    def read_file(self, owner: str, repo: str, path: str) -> Tuple[str, str]:
        """读取文件内容（类似 read_file 工具）"""
        url = f"{self.api_base}/repos/{owner}/{repo}/contents/{path}"
        try:
            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                data = response.json()
                if data.get('encoding') == 'base64':
                    content = base64.b64decode(data['content']).decode('utf-8', errors='ignore')
                    return content, ""
                else:
                    return "", f"未知编码: {data.get('encoding')}"
            elif response.status_code == 404:
                return "", "文件不存在"
            elif response.status_code == 403:
                return "", "API 访问受限"
            else:
                return "", f"请求失败: {response.status_code}"
        except requests.exceptions.Timeout:
            return "", "请求超时"
        except Exception as e:
            return "", str(e)
    
    def get_commits(self, owner: str, repo: str, max_commits: int = 30) -> List[Dict]:
        """获取 commit 历史"""
        url = f"{self.api_base}/repos/{owner}/{repo}/commits"
        response = requests.get(url, params={"per_page": max_commits})
        if response.status_code == 200:
            return [{
                "sha": c["sha"],
                "short_sha": c["sha"][:7],
                "message": c["commit"]["message"].split("\n")[0],
                "author": c["commit"]["author"]["name"],
                "date": c["commit"]["author"]["date"],
            } for c in response.json()]
        return []
    
    def get_commit_diff(self, owner: str, repo: str, sha: str) -> Dict:
        """获取 commit 详情"""
        url = f"{self.api_base}/repos/{owner}/{repo}/commits/{sha}"
        response = requests.get(url)
        if response.status_code == 200:
            data = response.json()
            return {
                "sha": sha,
                "message": data["commit"]["message"],
                "author": data["commit"]["author"]["name"],
                "date": data["commit"]["author"]["date"],
                "files": [{
                    "filename": f["filename"],
                    "status": f["status"],
                    "patch": f.get("patch", "")[:2000]
                } for f in data.get("files", [])]
            }
        return {}


# ==================== 代码分析工具 ====================

class CodeAnalysisTool:
    """代码分析工具类"""
    
    @staticmethod
    def extract_python_definitions(content: str, file_path: str) -> List[CodeDefinition]:
        """从 Python 代码中提取定义（类似 list_code_definition_names）"""
        definitions = []
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    definitions.append(CodeDefinition(
                        name=node.name,
                        type="class",
                        file_path=file_path,
                        line_number=node.lineno,
                        signature=f"class {node.name}",
                        docstring=ast.get_docstring(node) or ""
                    ))
                elif isinstance(node, ast.FunctionDef) or isinstance(node, ast.AsyncFunctionDef):
                    args = [a.arg for a in node.args.args]
                    definitions.append(CodeDefinition(
                        name=node.name,
                        type="function",
                        file_path=file_path,
                        line_number=node.lineno,
                        signature=f"def {node.name}({', '.join(args)})",
                        docstring=ast.get_docstring(node) or ""
                    ))
        except:
            pass
        return definitions
    
    @staticmethod
    def extract_js_definitions(content: str, file_path: str) -> List[CodeDefinition]:
        """从 JavaScript/TypeScript 代码中提取定义（使用正则）"""
        definitions = []
        
        # 类定义
        for match in re.finditer(r'class\s+(\w+)', content):
            line_num = content[:match.start()].count('\n') + 1
            definitions.append(CodeDefinition(
                name=match.group(1),
                type="class",
                file_path=file_path,
                line_number=line_num,
                signature=f"class {match.group(1)}"
            ))
        
        # 函数定义
        patterns = [
            r'function\s+(\w+)\s*\(([^)]*)\)',
            r'(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>',
            r'(?:const|let|var)\s+(\w+)\s*=\s*function',
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                definitions.append(CodeDefinition(
                    name=match.group(1),
                    type="function",
                    file_path=file_path,
                    line_number=line_num,
                    signature=match.group(0)[:60]
                ))
        
        return definitions
    
    @staticmethod
    def search_patterns(content: str, file_path: str, patterns: Dict) -> List[PatternMatch]:
        """搜索敏感模式（类似 search_files 工具）"""
        matches = []
        lines = content.split('\n')
        
        for name, pattern_info in patterns.items():
            for match in re.finditer(pattern_info["pattern"], content, re.IGNORECASE):
                line_num = content[:match.start()].count('\n')
                
                # 获取上下文（前后各2行）
                start_line = max(0, line_num - 2)
                end_line = min(len(lines), line_num + 3)
                context = '\n'.join(lines[start_line:end_line])
                
                matches.append(PatternMatch(
                    pattern_name=name,
                    file_path=file_path,
                    line_number=line_num + 1,
                    matched_text=match.group(0)[:100],
                    context=context,
                    risk_level=pattern_info["risk"]
                ))
        
        return matches
    
    @staticmethod
    def extract_imports(content: str, file_path: str) -> List[str]:
        """提取导入依赖"""
        imports = []
        
        # Python imports
        for match in re.finditer(r'^(?:from\s+(\S+)\s+)?import\s+(.+)$', content, re.MULTILINE):
            if match.group(1):
                imports.append(match.group(1))
            else:
                imports.extend([i.strip().split()[0] for i in match.group(2).split(',')])
        
        # JavaScript imports
        for match in re.finditer(r'(?:import|require)\s*\(?["\']([^"\']+)["\']', content):
            imports.append(match.group(1))
        
        return imports


# ==================== Agent 主类 ====================

class SecurityAnalyzerAgent:
    """安全分析 Agent - 使用多步骤分析流程"""
    
    def __init__(self, llm_client: 'LLMClient'):
        self.github = GitHubTool()
        self.analyzer = CodeAnalysisTool()
        self.llm = llm_client
        self.context = AnalysisContext()
    
    def log(self, message: str):
        """记录日志"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        log_entry = f"[{timestamp}] {message}"
        self.context.logs.append(log_entry)
        print(log_entry)
    
    def set_phase(self, phase: AnalysisPhase):
        """设置当前阶段"""
        self.context.current_phase = phase
        self.log(f"📌 进入阶段: {phase.value}")
    
    # ========== 步骤 1: 扫描文件结构 ==========
    def step_scan_structure(self, github_url: str) -> Tuple[bool, str]:
        """扫描项目文件结构"""
        self.set_phase(AnalysisPhase.SCAN_STRUCTURE)
        
        try:
            self.context.github_url = github_url
            owner, repo = self.github.parse_url(github_url)
            self.context.owner = owner
            self.context.repo = repo
            
            self.log(f"📂 正在扫描仓库: {owner}/{repo}")
            
            file_tree, error = self.github.list_files(owner, repo)
            
            if error:
                self.log(f"⚠️ 获取文件树时出现问题: {error}")
            
            if not file_tree:
                return False, f"无法获取文件列表: {error or '未知错误'}"
            
            self.context.file_tree = file_tree
            
            # 统计文件类型
            file_types: Dict[str, int] = {}
            for item in file_tree:
                if item['type'] == 'blob':
                    ext = item['path'].split('.')[-1] if '.' in item['path'] else 'other'
                    file_types[ext] = file_types.get(ext, 0) + 1
            
            self.log(f"📊 文件统计: {len(file_tree)} 个条目")
            self.log(f"📊 文件类型分布: {dict(sorted(file_types.items(), key=lambda x: -x[1])[:10])}")
            
            return True, ""
        except Exception as e:
            self.log(f"❌ 扫描失败: {str(e)}")
            return False, str(e)
    
    # ========== 步骤 2: 识别入口文件 ==========
    def step_identify_entry_files(self) -> bool:
        """识别项目入口文件"""
        self.set_phase(AnalysisPhase.IDENTIFY_ENTRY)
        
        entry_files = []
        all_paths = [item['path'] for item in self.context.file_tree if item['type'] == 'blob']
        
        # 检查已知的入口文件
        for category, patterns in ENTRY_FILE_PATTERNS.items():
            for pattern in patterns:
                for path in all_paths:
                    if path.endswith(pattern) or path == pattern:
                        entry_files.append(path)
                        self.log(f"🎯 发现入口文件 ({category}): {path}")
        
        # 去重并保存
        self.context.entry_files = list(set(entry_files))
        self.log(f"📍 识别到 {len(self.context.entry_files)} 个入口文件")
        
        return len(self.context.entry_files) > 0
    
    # ========== 步骤 3: 读取关键文件 ==========
    def step_read_files(self, max_files: int = 30) -> Tuple[bool, str]:
        """读取关键文件内容"""
        self.set_phase(AnalysisPhase.EXTRACT_DEFINITIONS)
        
        # 代码文件扩展名 - 扩展支持更多类型
        code_extensions = {'.py', '.js', '.ts', '.jsx', '.tsx', '.java', '.go', '.rs',
                         '.rb', '.php', '.vue', '.svelte', '.c', '.cpp', '.h', '.hpp',
                         '.cs', '.swift', '.kt', '.scala', '.lua', '.r', '.m', '.mm',
                         '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd'}
        config_extensions = {'.json', '.yaml', '.yml', '.toml', '.env', '.ini', '.cfg',
                           '.xml', '.properties', '.conf', '.config'}
        doc_extensions = {'.md', '.txt', '.rst'}
        
        # 优先文件关键词
        priority_keywords = {'config', 'settings', 'env', 'secret', 'auth', 'api',
                           'database', 'db', 'credential', 'key', 'token', 'privacy',
                           'collect', 'track', 'analytics', 'telemetry', 'upload',
                           'send', 'post', 'request', 'http', 'fetch'}
        
        # 跳过的目录
        skip_dirs = {'node_modules', 'vendor', '__pycache__', '.git', 'dist', 'build',
                    'target', 'bin', 'obj', '.idea', '.vscode', 'coverage', 'test',
                    'tests', 'spec', 'specs', '__tests__', 'docs', 'doc', 'examples'}
        
        # 分类文件
        priority_files = []
        code_files = []
        other_files = []
        
        all_blobs = [item for item in self.context.file_tree if item.get('type') == 'blob']
        self.log(f"📊 共发现 {len(all_blobs)} 个文件")
        
        for item in self.context.file_tree:
            if item.get('type') != 'blob':
                continue
            
            path = item['path']
            
            # 跳过无关目录
            path_parts = path.lower().split('/')
            if any(skip in path_parts for skip in skip_dirs):
                continue
            
            # 跳过过大的文件（通过文件名判断，如 min.js, bundle.js）
            filename = path.split('/')[-1].lower()
            if any(skip in filename for skip in ['.min.', 'bundle.', 'vendor.', 'chunk.']):
                continue
            
            ext = '.' + path.split('.')[-1] if '.' in path else ''
            
            # 入口文件最优先
            if path in self.context.entry_files:
                priority_files.insert(0, path)
            # 配置文件和含敏感关键词的文件优先
            elif ext in config_extensions or any(kw in path.lower() for kw in priority_keywords):
                priority_files.append(path)
            # 普通代码文件
            elif ext in code_extensions:
                code_files.append(path)
            # 文档文件（README 等可能包含隐私说明）
            elif ext in doc_extensions and len(other_files) < 5:
                other_files.append(path)
        
        # 合并并限制数量
        files_to_read = (priority_files + code_files + other_files)[:max_files]
        
        self.log(f"📖 准备读取 {len(files_to_read)} 个文件")
        self.log(f"   优先文件: {len(priority_files)}, 代码文件: {len(code_files)}, 其他: {len(other_files)}")
        
        if not files_to_read:
            # 如果没有找到符合条件的文件，尝试读取任意文件
            self.log("⚠️ 未找到标准代码文件，尝试读取其他文件...")
            for item in self.context.file_tree[:max_files]:
                if item.get('type') == 'blob':
                    path = item['path']
                    # 跳过明显的二进制文件
                    ext = '.' + path.split('.')[-1] if '.' in path else ''
                    binary_exts = {'.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.woff',
                                  '.woff2', '.ttf', '.eot', '.mp3', '.mp4', '.zip', '.tar',
                                  '.gz', '.rar', '.pdf', '.exe', '.dll', '.so', '.dylib'}
                    if ext.lower() not in binary_exts:
                        files_to_read.append(path)
        
        if not files_to_read:
            return False, "未找到可分析的文件"
        
        read_errors = []
        for path in files_to_read:
            content, error = self.github.read_file(self.context.owner, self.context.repo, path)
            if content:
                self.context.file_contents[path] = content
                self.log(f"  ✓ 读取: {path} ({len(content)} 字符)")
            elif error:
                read_errors.append(f"{path}: {error}")
                self.log(f"  ✗ 失败: {path} - {error}")
        
        if not self.context.file_contents:
            error_summary = "; ".join(read_errors[:5])
            return False, f"无法读取任何文件。错误: {error_summary}"
        
        return True, ""
    
    # ========== 步骤 4: 提取代码定义 ==========
    def step_extract_definitions(self) -> bool:
        """提取代码定义（类、函数等）"""
        
        for path, content in self.context.file_contents.items():
            if path.endswith('.py'):
                defs = self.analyzer.extract_python_definitions(content, path)
                self.context.definitions.extend(defs)
            elif path.endswith(('.js', '.ts', '.jsx', '.tsx')):
                defs = self.analyzer.extract_js_definitions(content, path)
                self.context.definitions.extend(defs)
        
        self.log(f"📝 提取到 {len(self.context.definitions)} 个代码定义")
        
        # 记录重要定义
        for d in self.context.definitions[:20]:
            self.log(f"  • {d.type}: {d.signature} @ {d.file_path}:{d.line_number}")
        
        return True
    
    # ========== 步骤 5: 搜索敏感模式 ==========
    def step_search_sensitive_patterns(self) -> bool:
        """搜索敏感数据模式"""
        self.set_phase(AnalysisPhase.SEARCH_PATTERNS)
        
        for path, content in self.context.file_contents.items():
            matches = self.analyzer.search_patterns(content, path, SENSITIVE_PATTERNS)
            self.context.pattern_matches.extend(matches)
        
        # 按风险等级排序
        self.context.pattern_matches.sort(key=lambda x: {'high': 0, 'medium': 1, 'low': 2}[x.risk_level])
        
        self.log(f"🔍 发现 {len(self.context.pattern_matches)} 个敏感模式匹配")
        
        # 记录高风险匹配
        high_risk = [m for m in self.context.pattern_matches if m.risk_level == 'high']
        for m in high_risk[:10]:
            self.log(f"  ⚠️ [{m.pattern_name}] {m.file_path}:{m.line_number} - {m.matched_text[:50]}")
        
        return True
    
    # ========== 步骤 6: 分析依赖关系 ==========
    def step_analyze_dependencies(self) -> bool:
        """分析文件依赖关系"""
        self.set_phase(AnalysisPhase.ANALYZE_DEPENDENCIES)
        
        for path, content in self.context.file_contents.items():
            imports = self.analyzer.extract_imports(content, path)
            if imports:
                self.context.dependencies[path] = imports
        
        self.log(f"🔗 分析了 {len(self.context.dependencies)} 个文件的依赖关系")
        
        return True
    
    # ========== 步骤 7: LLM 深度分析 ==========
    def step_llm_reasoning(self, model: str, llm_params: Dict[str, Any]) -> str:
        """使用 LLM 进行深度分析 - 面向普通用户"""
        self.set_phase(AnalysisPhase.LLM_REASONING)
        
        # 构建分析上下文
        context_summary = self._build_analysis_context()
        
        prompt = f"""你是一个帮助普通用户理解软件隐私的专家。请用**通俗易懂的语言**分析这个项目，告诉用户：

**如果用户使用这个软件/网站，他们的什么信息可能会被收集？**

## 项目信息
- 仓库: {self.context.owner}/{self.context.repo}

## 代码中发现的敏感模式
{self._format_pattern_matches()}

## 关键代码内容
{context_summary}

---

## 请按以下格式输出分析结果：

### 📋 信息收集总览

用一段简单的话告诉用户：这个项目会收集哪些信息？是否会上传到服务器？总体上是否安全？

### 📊 详细信息收集清单

请用下面的表格列出所有可能被收集的用户信息：

| 信息类型 | 通俗说明 | 收集时机 | 去向 | 风险 | 建议 |
|----------|----------|----------|------|------|------|
| 例：邮箱地址 | 你注册时填写的邮箱 | 注册/登录时 | 发送到服务器存储 | 🟡 中 | 可使用临时邮箱 |

**信息类型说明**（只列出代码中真正存在的）：
- 账号信息：用户名、邮箱、密码、手机号等
- 设备信息：IP地址、设备型号、操作系统、浏览器信息等
- 位置信息：GPS定位、IP定位、地区等
- 使用记录：浏览历史、搜索记录、点击行为等
- 支付信息：银行卡、支付账号等
- 文件内容：你上传或处理的文件内容
- 其他

**收集时机**：说明什么时候会收集（如：启动时、登录时、使用某功能时）
**去向**：信息会被发送到哪里（如：本地存储、发送到xxx.com、发送到开发者服务器）
**风险等级**：🔴 高（敏感信息会上传）、🟡 中（收集但可能仅本地使用）、🟢 低（正常功能需要）

### ⚠️ 重点关注

列出用户最应该注意的2-3个隐私风险点，用通俗的语言解释为什么要关注。

### 💡 给用户的建议

根据分析结果，给普通用户一些实用的建议，比如：
- 是否建议使用这个软件/网站？
- 使用时需要注意什么？
- 如何保护自己的隐私？

### 🔍 发现的外部连接

列出代码中发现的所有外部URL/API地址，说明这些连接是做什么用的。

---

**重要提示**：
1. 不要使用技术术语，用普通人能理解的话解释
2. 如果没有发现某类信息收集，就不要列在表格里
3. 要区分"本地处理"和"上传到服务器"的区别
4. 如果无法确定某信息是否上传，请明确说明"无法确定"

请开始分析："""

        self.log("🤖 正在进行 LLM 深度分析...")
        self.log(f"📋 LLM 参数: {llm_params}")
        
        try:
            # 构建 API 调用参数
            api_params = {
                "model": model,
                "messages": [
                    {"role": "system", "content": "你是一个帮助普通用户理解软件隐私的专家。你的任务是用通俗易懂的语言，告诉用户使用某个软件/网站后，他们的什么信息可能会被收集。不要使用技术术语，要像跟朋友解释一样简单明了。"},
                    {"role": "user", "content": prompt}
                ],
            }
            
            # 添加用户配置的参数（只添加非空值）
            if llm_params.get('max_tokens'):
                api_params['max_tokens'] = int(llm_params['max_tokens'])
            if llm_params.get('temperature') is not None:
                api_params['temperature'] = float(llm_params['temperature'])
            if llm_params.get('top_p') is not None and llm_params['top_p'] > 0:
                api_params['top_p'] = float(llm_params['top_p'])
            if llm_params.get('top_k') is not None and llm_params['top_k'] > 0:
                api_params['top_k'] = int(llm_params['top_k'])
            if llm_params.get('frequency_penalty') is not None:
                api_params['frequency_penalty'] = float(llm_params['frequency_penalty'])
            if llm_params.get('presence_penalty') is not None:
                api_params['presence_penalty'] = float(llm_params['presence_penalty'])
            
            response = self.llm.client.chat.completions.create(**api_params)
            result = response.choices[0].message.content
            return result if result else "分析完成，但未返回内容"
        except Exception as e:
            return f"LLM 分析失败: {str(e)}"
    
    def _build_analysis_context(self) -> str:
        """构建分析上下文摘要"""
        summaries = []
        
        # 优先展示入口文件和敏感文件
        priority_paths = self.context.entry_files.copy()
        for match in self.context.pattern_matches:
            if match.file_path not in priority_paths:
                priority_paths.append(match.file_path)
        
        for path in priority_paths[:10]:
            if path in self.context.file_contents:
                content = self.context.file_contents[path]
                # 截取关键部分
                truncated = content[:3000] if len(content) > 3000 else content
                summaries.append(f"### 文件: {path}\n```\n{truncated}\n```\n")
        
        return "\n".join(summaries)
    
    def _format_definitions(self) -> str:
        """格式化代码定义"""
        if not self.context.definitions:
            return "无"
        
        lines = []
        for d in self.context.definitions[:30]:
            lines.append(f"- [{d.type}] `{d.signature}` @ {d.file_path}:{d.line_number}")
        return "\n".join(lines)
    
    def _format_pattern_matches(self) -> str:
        """格式化模式匹配结果"""
        if not self.context.pattern_matches:
            return "未发现敏感模式"
        
        lines = []
        for m in self.context.pattern_matches[:30]:
            risk_icon = {'high': '🔴', 'medium': '🟡', 'low': '🟢'}[m.risk_level]
            lines.append(f"- {risk_icon} **{m.pattern_name}** @ {m.file_path}:{m.line_number}")
            lines.append(f"  匹配: `{m.matched_text[:60]}`")
        return "\n".join(lines)
    
    # ========== 步骤 8: 生成报告 ==========
    def step_generate_report(self, llm_analysis: str) -> str:
        """生成最终分析报告 - 面向普通用户"""
        self.set_phase(AnalysisPhase.GENERATE_REPORT)
        
        # 简化的用户友好报告
        report = f"""# 🔍 项目隐私分析报告

> **分析目标**: 告诉你使用这个项目/网站后，你的什么信息可能会被收集

## 📌 项目信息
- **项目地址**: [{self.context.owner}/{self.context.repo}]({self.context.github_url})
- **分析时间**: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

---

{llm_analysis}

---

<details>
<summary>📋 技术细节（点击展开）</summary>

### 分析过程日志
```
{chr(10).join(self.context.logs[-20:])}
```

### 扫描的文件 ({len(self.context.file_contents)} 个)
```
{chr(10).join(sorted(self.context.file_contents.keys())[:30])}
{'...' if len(self.context.file_contents) > 30 else ''}
```

### 检测到的敏感模式 ({len(self.context.pattern_matches)} 处)
{self._format_pattern_matches_simple()}

</details>

---

> ⚠️ **免责声明**: 此分析由 AI 自动生成，仅供参考。AI 可能遗漏或误判某些内容。如需确定性结论，请咨询专业安全人员。
"""
        return report
    
    def _format_pattern_matches_simple(self) -> str:
        """简化的模式匹配格式"""
        if not self.context.pattern_matches:
            return "未检测到明显的敏感数据模式"
        
        # 按类别分组
        categories: Dict[str, List[PatternMatch]] = {}
        for m in self.context.pattern_matches:
            cat = SENSITIVE_PATTERNS.get(m.pattern_name, {}).get('category', '其他')
            if cat not in categories:
                categories[cat] = []
            categories[cat].append(m)
        
        lines = []
        for cat, matches in categories.items():
            lines.append(f"\n**{cat}** ({len(matches)} 处)")
            for m in matches[:5]:  # 每类最多显示5个
                risk_icon = {'high': '🔴', 'medium': '🟡', 'low': '🟢'}[m.risk_level]
                lines.append(f"- {risk_icon} `{m.file_path}` 第{m.line_number}行")
        
        return "\n".join(lines)
    
    # ========== 主分析流程 ==========
    def analyze(self, github_url: str, model: str, llm_params: Dict[str, Any], progress_callback: Optional[Callable] = None) -> str:
        """执行完整的多步骤分析流程"""
        
        def update_progress(value: float, desc: str):
            if progress_callback:
                progress_callback(value, desc=desc)
        
        # 重置上下文
        self.context = AnalysisContext()
        
        try:
            # 步骤 1: 扫描文件结构
            update_progress(0.05, "扫描项目文件结构...")
            success, error = self.step_scan_structure(github_url)
            if not success:
                return f"❌ 无法扫描项目结构: {error}\n\n请检查：\n1. 仓库地址是否正确\n2. 仓库是否公开\n3. GitHub API 是否可访问"
            
            # 步骤 2: 识别入口文件
            update_progress(0.15, "识别入口文件...")
            self.step_identify_entry_files()
            
            # 步骤 3: 读取关键文件
            update_progress(0.25, "读取关键文件...")
            success, error = self.step_read_files()
            if not success:
                return f"❌ 无法读取文件: {error}\n\n请检查 GitHub API 访问是否正常"
            
            # 步骤 4: 提取代码定义
            update_progress(0.40, "提取代码定义...")
            self.step_extract_definitions()
            
            # 步骤 5: 搜索敏感模式
            update_progress(0.55, "搜索敏感数据模式...")
            self.step_search_sensitive_patterns()
            
            # 步骤 6: 分析依赖关系
            update_progress(0.65, "分析依赖关系...")
            self.step_analyze_dependencies()
            
            # 步骤 7: LLM 深度分析
            update_progress(0.75, "AI 深度分析中...")
            llm_analysis = self.step_llm_reasoning(model, llm_params)
            
            # 步骤 8: 生成报告
            update_progress(0.95, "生成分析报告...")
            report = self.step_generate_report(llm_analysis)
            
            update_progress(1.0, "分析完成！")
            return report
            
        except Exception as e:
            return f"❌ 分析过程出错: {str(e)}"


# ==================== LLM 客户端 ====================

class LLMClient:
    """LLM API 客户端"""
    
    def __init__(self, api_url: str, api_key: str):
        self.api_url = api_url.rstrip('/')
        self.api_key = api_key
        self.client = OpenAI(base_url=self.api_url, api_key=self.api_key)
    
    def get_models(self) -> List[str]:
        """获取可用模型列表"""
        try:
            models = self.client.models.list()
            return [model.id for model in models.data]
        except Exception as e:
            raise Exception(f"获取模型列表失败: {str(e)}")
    
    def analyze_commit_history(self, model: str, commits_data: List[Dict], llm_params: Dict[str, Any]) -> str:
        """分析 commit 历史 - 面向普通用户"""
        commits_summary = []
        for commit in commits_data:
            info = f"=== Commit: {commit['sha'][:7]} ===\n"
            info += f"日期: {commit['date']}\n作者: {commit['author']}\n消息: {commit['message']}\n"
            for f in commit.get('files', []):
                info += f"  - {f['filename']} ({f['status']})\n"
                if f.get('patch'):
                    info += f"    ```\n{f['patch'][:1000]}\n    ```\n"
            commits_summary.append(info)
        
        prompt = f"""你是帮助普通用户理解软件隐私变化的专家。请分析这些代码更新，告诉用户：

**这个项目在更新过程中，数据收集行为有什么变化？**

## 代码更新记录
{chr(10).join(commits_summary)}

---

## 请用以下格式输出（用通俗语言，不要技术术语）：

### 📅 隐私变化时间线

用下表说明每次更新对用户隐私的影响：

| 更新日期 | 变化类型 | 影响说明 | 风险变化 |
|----------|----------|----------|----------|
| 2024-01-01 | 🆕 新增收集 | 开始收集用户的xxx信息 | ⬆️ 风险增加 |

**变化类型**：
- 🆕 新增收集：开始收集某种新的用户信息
- 📈 范围扩大：收集更多信息或发送到更多地方
- 📉 范围缩小：减少数据收集（对用户有利）
- 🔧 方式改变：收集方式变化
- ⚠️ 引入风险：可能引入安全问题

**风险变化**：⬆️ 增加、⬇️ 减少、➡️ 不变

### 💡 给用户的建议

- 如果你使用的是旧版本，是否需要更新？
- 新版本在隐私方面是更好还是更差？
- 有什么需要特别注意的？

请开始分析（用普通人能理解的话）："""

        try:
            # 构建 API 调用参数
            api_params = {
                "model": model,
                "messages": [
                    {"role": "system", "content": "你是代码安全分析师，专注于追踪代码变更中的安全问题。"},
                    {"role": "user", "content": prompt}
                ],
            }
            
            # 添加用户配置的参数
            if llm_params.get('max_tokens'):
                api_params['max_tokens'] = int(llm_params['max_tokens'])
            if llm_params.get('temperature') is not None:
                api_params['temperature'] = float(llm_params['temperature'])
            if llm_params.get('top_p') is not None and llm_params['top_p'] > 0:
                api_params['top_p'] = float(llm_params['top_p'])
            if llm_params.get('top_k') is not None and llm_params['top_k'] > 0:
                api_params['top_k'] = int(llm_params['top_k'])
            if llm_params.get('frequency_penalty') is not None:
                api_params['frequency_penalty'] = float(llm_params['frequency_penalty'])
            if llm_params.get('presence_penalty') is not None:
                api_params['presence_penalty'] = float(llm_params['presence_penalty'])
            
            response = self.client.chat.completions.create(**api_params)
            return response.choices[0].message.content or "分析完成"
        except Exception as e:
            return f"分析失败: {str(e)}"


# ==================== 全局变量 ====================

github_tool = GitHubTool()
llm_client: Optional[LLMClient] = None
agent: Optional[SecurityAnalyzerAgent] = None
cached_commits: List[Dict] = []


# ==================== Gradio 接口函数 ====================

def fetch_models(api_url: str, api_key: str):
    """获取模型列表"""
    global llm_client
    if not api_url or not api_key:
        return gr.Dropdown(choices=[], value=None), "❌ 请填写 API URL 和 API Key"
    try:
        llm_client = LLMClient(api_url, api_key)
        models = llm_client.get_models()
        if not models:
            return gr.Dropdown(choices=[], value=None), "⚠️ 模型列表为空"
        return gr.Dropdown(choices=models, value=models[0]), f"✅ 获取到 {len(models)} 个模型"
    except Exception as e:
        return gr.Dropdown(choices=[], value=None), f"❌ 获取失败: {str(e)}"


def analyze_project(github_url: str, api_url: str, api_key: str, model: str,
                   max_tokens: int, temperature: float, top_p: float, top_k: int,
                   frequency_penalty: float, presence_penalty: float,
                   progress=gr.Progress()):
    """分析 GitHub 项目"""
    global llm_client, agent
    
    if not github_url:
        return "❌ 请输入 GitHub 项目地址"
    if not api_url or not api_key:
        return "❌ 请填写 LLM API 配置"
    if not model:
        return "❌ 请选择一个模型"
    
    # 构建 LLM 参数字典
    llm_params = {
        'max_tokens': max_tokens,
        'temperature': temperature,
        'top_p': top_p,
        'top_k': top_k,
        'frequency_penalty': frequency_penalty,
        'presence_penalty': presence_penalty,
    }
    
    try:
        if llm_client is None:
            llm_client = LLMClient(api_url, api_key)
        
        agent = SecurityAnalyzerAgent(llm_client)
        return agent.analyze(github_url, model, llm_params, progress)
    except Exception as e:
        return f"❌ 分析失败: {str(e)}"


def fetch_commits(github_url: str):
    """获取 commit 列表"""
    global cached_commits
    if not github_url:
        return gr.Dropdown(choices=[], value=None), "❌ 请先输入 GitHub 项目地址"
    try:
        owner, repo = github_tool.parse_url(github_url)
        commits = github_tool.get_commits(owner, repo, 50)
        if not commits:
            return gr.Dropdown(choices=[], value=None), "⚠️ 未找到 commit"
        cached_commits = commits
        choices = [f"{c['short_sha']} - {c['date'][:10]} - {c['message'][:40]}" for c in commits]
        return gr.Dropdown(choices=choices, value=None, multiselect=True), f"✅ 找到 {len(commits)} 个 commit"
    except Exception as e:
        return gr.Dropdown(choices=[], value=None), f"❌ 获取失败: {str(e)}"


def analyze_history(github_url: str, api_url: str, api_key: str, model: str, selected_commits: List[str],
                   max_tokens: int, temperature: float, top_p: float, top_k: int,
                   frequency_penalty: float, presence_penalty: float,
                   progress=gr.Progress()):
    """分析 commit 历史"""
    global llm_client, cached_commits
    
    if not all([github_url, api_url, api_key, model, selected_commits]):
        return "❌ 请完成所有配置并选择 commit"
    
    # 构建 LLM 参数字典
    llm_params = {
        'max_tokens': max_tokens,
        'temperature': temperature,
        'top_p': top_p,
        'top_k': top_k,
        'frequency_penalty': frequency_penalty,
        'presence_penalty': presence_penalty,
    }
    
    try:
        owner, repo = github_tool.parse_url(github_url)
        
        progress(0.2, desc="获取 commit 详情...")
        commits_data = []
        for i, selected in enumerate(selected_commits):
            sha = selected.split(" - ")[0]
            full_sha = next((c['sha'] for c in cached_commits if c['short_sha'] == sha), None)
            if full_sha:
                detail = github_tool.get_commit_diff(owner, repo, full_sha)
                if detail:
                    commits_data.append(detail)
            progress(0.2 + 0.4 * (i+1) / len(selected_commits))
        
        if not commits_data:
            return "❌ 未能获取 commit 详情"
        
        progress(0.7, desc="AI 分析历史变化...")
        if llm_client is None:
            llm_client = LLMClient(api_url, api_key)
        
        analysis = llm_client.analyze_commit_history(model, commits_data, llm_params)
        
        progress(1.0, desc="完成！")
        
        return f"""## 📜 Commit 历史安全分析

### 分析的 Commit
| SHA | 日期 | 作者 | 消息 |
|-----|------|------|------|
""" + "\n".join([f"| `{c['sha'][:7]}` | {c['date'][:10]} | {c['author']} | {c['message'][:40]} |" for c in commits_data]) + f"""

---

{analysis}
"""
    except Exception as e:
        return f"❌ 分析失败: {str(e)}"


# ==================== Gradio UI ====================

def create_ui():
    with gr.Blocks(title="项目隐私分析工具") as app:
        gr.Markdown("""
        # 🔍 项目隐私分析工具
        
        ## 这个工具能帮你什么？
        
        当你想使用某个 GitHub 上的开源项目，或者访问基于某项目搭建的网站时，你可能想知道：
        
        > **"使用这个软件/网站后，我的什么信息会被收集？会被发送到哪里？"**
        
        这个工具会自动分析项目代码，用**通俗易懂的语言**告诉你答案。
        
        ---
        """)
        
        with gr.Row():
            with gr.Column(scale=1):
                gr.Markdown("### 📝 项目配置")
                github_url_input = gr.Textbox(
                    label="GitHub 项目地址",
                    placeholder="https://github.com/owner/repo",
                    info="输入要分析的仓库地址"
                )
                
                gr.Markdown("### 🤖 LLM API 配置")
                api_url_input = gr.Textbox(label="API URL", placeholder="https://api.openai.com/v1")
                api_key_input = gr.Textbox(label="API Key", type="password", placeholder="sk-...")
                
                with gr.Row():
                    fetch_models_btn = gr.Button("🔄 获取模型", variant="secondary")
                    model_status = gr.Textbox(label="状态", interactive=False, scale=2)
                
                model_dropdown = gr.Dropdown(label="选择模型", choices=[], interactive=True)
                
                gr.Markdown("### ⚙️ LLM 参数配置")
                with gr.Row():
                    max_tokens_input = gr.Number(
                        label="Max Tokens",
                        value=4096,
                        minimum=100,
                        maximum=200000,
                        info="最大输出 token 数（某些模型如 thinking 模式需要 >32768）"
                    )
                    temperature_input = gr.Slider(
                        label="Temperature",
                        value=0.1,
                        minimum=0,
                        maximum=2,
                        step=0.1,
                        info="控制随机性，越低越确定"
                    )
                
                with gr.Row():
                    top_p_input = gr.Slider(
                        label="Top P",
                        value=0,
                        minimum=0,
                        maximum=1,
                        step=0.05,
                        info="核采样参数（0表示不使用）"
                    )
                    top_k_input = gr.Number(
                        label="Top K",
                        value=0,
                        minimum=0,
                        maximum=100,
                        info="Top-K 采样（0表示不使用）"
                    )
                
                with gr.Row():
                    frequency_penalty_input = gr.Slider(
                        label="Frequency Penalty",
                        value=0,
                        minimum=-2,
                        maximum=2,
                        step=0.1,
                        info="频率惩罚"
                    )
                    presence_penalty_input = gr.Slider(
                        label="Presence Penalty",
                        value=0,
                        minimum=-2,
                        maximum=2,
                        step=0.1,
                        info="存在惩罚"
                    )
            
            with gr.Column(scale=2):
                with gr.Tabs():
                    with gr.TabItem("🔍 分析项目隐私"):
                        gr.Markdown("""
                        ### 使用说明
                        1. 在左侧输入 GitHub 项目地址
                        2. 配置 AI 服务（需要 OpenAI 兼容的 API）
                        3. 点击"开始分析"
                        4. 等待分析完成，查看你的信息会被如何收集
                        
                        **分析内容包括**：
                        - 📧 账号信息（邮箱、密码、手机号等）
                        - 📍 位置信息（GPS、IP 地址等）
                        - 💻 设备信息（设备型号、系统版本等）
                        - 📝 使用记录（浏览历史、操作记录等）
                        - 🌐 网络连接（数据发送到哪些服务器）
                        """)
                        analyze_btn = gr.Button("🚀 开始分析", variant="primary", size="lg")
                        result_output = gr.Markdown(value='*点击「开始分析」后，分析结果将在这里显示...*')
                    
                    with gr.TabItem("📜 查看更新历史"):
                        gr.Markdown("""
                        ### 追踪隐私变化
                        查看项目在不同版本中，数据收集行为有什么变化。
                        
                        这可以帮助你了解：
                        - 新版本是否收集了更多信息？
                        - 旧版本是否更安全？
                        - 什么时候引入了某项数据收集？
                        """)
                        with gr.Row():
                            fetch_commits_btn = gr.Button("📥 获取更新记录", variant="secondary")
                            commits_status = gr.Textbox(label="状态", interactive=False, scale=2)
                        commits_dropdown = gr.Dropdown(label="选择要分析的更新（可多选）", choices=[], multiselect=True)
                        analyze_history_btn = gr.Button("🔍 分析更新历史", variant="primary", size="lg")
                        history_output = gr.Markdown(value='*选择更新记录后，点击「分析更新历史」查看隐私变化...*')
        
        # 事件绑定
        fetch_models_btn.click(fetch_models, [api_url_input, api_key_input], [model_dropdown, model_status])
        analyze_btn.click(
            analyze_project,
            [github_url_input, api_url_input, api_key_input, model_dropdown,
             max_tokens_input, temperature_input, top_p_input, top_k_input,
             frequency_penalty_input, presence_penalty_input],
            result_output
        )
        fetch_commits_btn.click(fetch_commits, [github_url_input], [commits_dropdown, commits_status])
        analyze_history_btn.click(
            analyze_history,
            [github_url_input, api_url_input, api_key_input, model_dropdown, commits_dropdown,
             max_tokens_input, temperature_input, top_p_input, top_k_input,
             frequency_penalty_input, presence_penalty_input],
            history_output
        )
        
        gr.Markdown("""
        ---
        ### ❓ 常见问题
        
        **Q: 这个工具准确吗？**
        A: AI 分析仅供参考，可能遗漏或误判。如需确定性结论，请咨询专业人员。
        
        **Q: 分析结果显示会收集我的信息，我还能用吗？**
        A: 这取决于你的判断。很多数据收集是正常功能需要的（如登录需要账号），关键是看收集是否合理、是否上传到服务器。
        
        **Q: 本地使用和上传有什么区别？**
        A: "本地使用"意味着信息只在你的设备上处理，不会发送出去；"上传"意味着信息会被发送到开发者或第三方的服务器。
        """)
    
    return app


if __name__ == "__main__":
    app = create_ui()
    app.launch(server_name="0.0.0.0", server_port=7860)