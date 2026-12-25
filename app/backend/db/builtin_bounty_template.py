"""Builtin default bounty rule template (MCDSRC 阈值模板, 三层策略).

三层：1)severity_bands 严重度+基础赏金  2)business_levels 业务等级+系数
(definition 多行=多条判定口径)  3)asset_tiers 资产白名单(未命中=0)。
"""
import json

BUILTIN_RULE_SET_NAME = "MCDSRC 默认赏金规则"
BUILTIN_RULE_SET_DESCRIPTION = (
    "基于三层策略的赏金规则：严重度基础赏金(Extreme/Critical 200-500, High 100-200, "
    "Medium 30-40, Low 10-20) x 业务系数(核心10/一般4/边缘1, reject=0)。资产白名单外=0。CNY计价。"
)

BUILTIN_SOURCE_TEXT = "MCDSRC 赏金策略（阈值模板）\n三层策略：1)严重度与基础赏金(CNY)：严重/Extreme+Critical 200-500、高危/High 100-200、中危/Medium 30-40、低危/Low 10-20；2)业务等级与系数：核心 core 10 / 一般 general 4 / 边缘 edge 1 / 不接收 reject 0，各档判定口径见 definition（多行，每行一条）；3)资产白名单：仅接受 asset_tiers 列出的我方域名，未命中即 reject 0。\n赏金 = 严重度基础赏金 × 业务系数。"
_BUILTIN_STRUCTURED = "{\"currency\": \"CNY\", \"severity_bands\": [{\"name\": \"Extreme\", \"min\": 200, \"max\": 500, \"factor\": 1, \"description\": \"严重漏洞（Extreme）—— 直接获取系统权限/严重逻辑缺陷/严重信息泄露/核心业务拒绝服务\", \"criteria\": [\"直接获取系统权限：命令注入、远程命令执行、上传获取WebShell、SQL注入获取系统权限\", \"严重逻辑缺陷：任意账号登录、任意账号密码修改、任意账号资金消费、交易支付问题\", \"严重信息泄露：核心数据库SQL注入、可获取大量用户敏感信息\", \"直接导致核心业务拒绝服务的漏洞（远程拒绝服务等）\"], \"examples\": [\"RCE获得服务器权限\", \"SQL注入获得管理员权限\", \"任意账号登录/密码重置\", \"支付接口任意金额\", \"核心DB批量数据泄露\"]}, {\"name\": \"Critical\", \"min\": 200, \"max\": 500, \"factor\": 1, \"description\": \"严重漏洞（Critical）—— 按严重档位处理，基础赏金与 Extreme 同档\", \"criteria\": [\"越权访问管理后台、核心业务非授权访问、核心业务后台弱口令\", \"能直接窃取对外关键业务用户身份信息（含重点页面存储型XSS、普通站点SQL注入）\", \"高风险信息泄露：可直接利用的敏感数据泄露、可导致站点大量用户身份信息泄露\"], \"examples\": [\"存储型XSS窃取管理员会话\", \"未授权访问后台管理系统\", \"SQL注入致用户信息泄露\", \"任意用户订单查询\", \"API越权获取敏感数据\"]}, {\"name\": \"High\", \"min\": 100, \"max\": 200, \"factor\": 1, \"description\": \"高危漏洞 —— 需交互获取身份信息、普通信息泄露、非敏感越权\", \"criteria\": [\"普通信息泄露：客户端明文密码存储等\", \"需交互才能获取用户身份信息的漏洞：反射型/DOM XSS、JSON Hijacking、CSRF、普通站点存储型XSS\", \"非敏感功能越权操作\"], \"examples\": [\"反射型XSS\", \"CSRF修改用户信息\", \"JSON Hijacking\", \"客户端明文存储密码\", \"非敏感API越权\"]}, {\"name\": \"Medium\", \"min\": 30, \"max\": 40, \"factor\": 1, \"description\": \"中危漏洞 —— 轻微信息泄露、URL跳转、本地拒绝服务\", \"criteria\": [\"轻微信息泄露：路径信息泄露、svn信息泄露、phpinfo、异常信息泄露\", \"URL跳转漏洞\", \"本地拒绝服务漏洞（含客户端本地崩溃、Android组件权限、普通应用权限问题）\"], \"examples\": [\"路径遍历致信息泄露\", \"Git/SVN仓库泄露\", \"URL跳转\", \"Android组件权限\", \"服务端异常信息泄露\"]}, {\"name\": \"Low\", \"min\": 10, \"max\": 20, \"factor\": 1, \"description\": \"低危漏洞 —— 难以利用但可能存在安全隐患\", \"criteria\": [\"难以利用但可能存在安全隐患：可传播利用的Self-XSS\", \"非重要的敏感操作CSRF\", \"需中间人攻击的远程代码执行\", \"轻微信息泄露\"], \"examples\": [\"Self-XSS\", \"非敏感CSRF\", \"需中间人的漏洞\", \"版本信息泄露\", \"CORS配置不当\"]}], \"business_levels\": [{\"key\": \"core\", \"label\": \"核心业务\", \"factor\": 10, \"definition\": \"核心业务：与点餐功能具备相关性，或直接作用于点餐功能的业务。\\n判定线索：title/description/URL 中出现点餐、下单、订单、购物车、支付、取餐、外卖等点餐链路功能。\"}, {\"key\": \"general\", \"label\": \"一般业务\", \"factor\": 4, \"definition\": \"一般业务：非点餐功能的其他自有业务。\\n判定线索：位于资产白名单内，且与点餐链路无相关性的业务系统（人事、会议、办公、营销等）。\"}, {\"key\": \"edge\", \"label\": \"边缘业务\", \"factor\": 1, \"definition\": \"边缘业务：不看功能属性，仅按域名特征判定。\\n判定线索：域名中带 dev/sit/uat 标识（如 dev-xxx.xxx / xxx-sit.xxx），或位于 open-pt.mcd.cn 域名下。\"}, {\"key\": \"reject\", \"label\": \"不接收\", \"factor\": 0, \"definition\": \"不接收：命中以下任一判定口径即输出 reject（赏金 0）。\\n1. 不涉及安全问题的 Bug：产品功能缺陷、网页乱码、样式混乱、兼容性问题\\n2. 未经验证的扫描器结果（APK 漏洞扫描器、AWVS、IBM APPSCAN 等）\\n3. 不能说明危害和利用手法，或不可复现且无关紧要的漏洞\\n4. 第三方公司/合作方/供应商等非自有业务系统\\n5. 网上已公开的安全漏洞\\n6. 同一漏洞产生多个报告，按最高级别只奖励一次\"}], \"asset_tiers\": [{\"name\": \"我方资产(白名单)\", \"patterns\": [\"mcdonalds.cn\", \"*.mcdonalds.cn\", \"mcd.com.cn\", \"*.mcd.com.cn\", \"mcdchina.net\", \"*.mcdchina.net\", \"mcd.cn\", \"*.mcd.cn\", \"mcdonalds.com.cn\", \"*.mcdonalds.com.cn\", \"bigmac.com.cn\", \"*.bigmac.com.cn\", \"4008-517-517.cn\", \"*.4008-517-517.cn\", \"rmhc.org.cn\", \"*.rmhc.org.cn\", \"mcd.cc\", \"*.mcd.cc\", \"mcd.cloud\", \"*.mcd.cloud\", \"rmhcchina.org\", \"*.rmhcchina.org\", \"aurum.style\", \"*.aurum.style\", \"mcd.co\", \"*.mcd.co\", \"mcd.mobi\", \"*.mcd.mobi\", \"mcd.style\", \"*.mcd.style\"], \"factor\": 1}], \"reply_templates\": {\"valid\": \"Thank you for the report. We verified the issue and recommend {severity} severity with a {currency} {amount} bounty.\", \"duplicate\": \"Thank you for the report. We identified this as a duplicate of {original_reference}.\", \"false_positive\": \"Thank you for the report. We could not reproduce the issue because {reason}.\", \"out_of_scope\": \"Thank you for the report. This appears to be out of scope because {reason}.\", \"needs_info\": \"Thank you for the report. We need more information to complete verification: {reason}.\", \"unsupported\": \"Thank you for the report. We could not safely verify this automatically: {reason}.\"}}"

BUILTIN_STRUCTURED_RULES = json.loads(_BUILTIN_STRUCTURED)


def structured_rules_match(obj) -> bool:
    """结构化内容是否等于内置标准版（幂等判据）。"""
    if isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except (TypeError, ValueError):
            return False
    if not isinstance(obj, dict):
        return False
    return json.loads(json.dumps(obj, sort_keys=True, ensure_ascii=False)) == \
        BUILTIN_STRUCTURED_RULES
