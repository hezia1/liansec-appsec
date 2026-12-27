"""Unit tests for P3 SCA & SAST hardening:
1. NVD CPE version-range false-positive guard (numeric tuple check against advisory prose)
2. Cross-source & Maven component-family CVE deduplication (GHSA preference + dual ratings)
3. Exact Java artifact prefix matching (no umbrella groupId bleed) & applicability guardrail
   (Windows installer, DevTools, WebFlux under MVC, WebSocket with 0 endpoints, disabled Tomcat features)
4. MyBatis XML <select id> block slicing & Java entity field <-> getter/setter pairing
5. Cross-finding same-file root-cause merge (overlapping config hardcoded secrets)
6. Single-item independent_review automatic timeout retry
7. Phase 0 profile non-crowding & global security/exception/config entry discovery
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
APP_DIR = REPO_ROOT / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from backend.services.autonomous_audit import merge_overlapping_findings  # noqa: E402
from backend.services.grype_intel import (  # noqa: E402
    detect_inapplicable_context,
    enforce_zero_fn_guardrail,
    is_core_runtime_package,
    is_nvd_advisory_version_false_positive,
)
from backend.services.java_source_evidence import (  # noqa: E402
    _collect_java_static_imports,
    _java_package_prefixes,
)
from backend.services.sast_arch_profile import build_architecture_profile  # noqa: E402
from backend.services.sast_context_slicer import (  # noqa: E402
    slice_brace_language_context,
    slice_xml_context,
)
from backend.services.sast_entries import collect_entries  # noqa: E402
from backend.services.sast_evidence import adjudicate, independent_review  # noqa: E402


class TestNvdVersionRangeGuard(unittest.TestCase):
    def test_cve_2026_32990_nvd_typo_filtered_for_9_0_102_but_kept_for_9_0_114(self) -> None:
        raw_match = {
            "vulnerability": {
                "id": "CVE-2026-32990",
                "namespace": "nvd:language:java",
                "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-32990",
                "description": (
                    "Improper Input Validation vulnerability in Apache Tomcat.\n"
                    "This issue affects Apache Tomcat: from 11.0.15 through 11.0.19, "
                    "from 10.1.50 through 10.1.52, from 9.0.113 through 9.0.115."
                ),
            },
            "matchDetails": [
                {"found": {"versionConstraint": ">= 9.0.13, < 9.0.116"}}
            ],
        }
        # 9.0.102 is strictly below 9.0.113 -> filtered as NVD CPE typo false positive
        is_fp, reason = is_nvd_advisory_version_false_positive("9.0.102", raw_match)
        self.assertTrue(is_fp)
        self.assertIn("9.0.113", reason or "")

        # 9.0.114 is inside 9.0.113..9.0.115 -> kept as valid match
        is_fp_valid, _ = is_nvd_advisory_version_false_positive("9.0.114", raw_match)
        self.assertFalse(is_fp_valid)

        # Ecosystem GHSA match is never filtered by this NVD-only guard
        ghsa_match = {
            "vulnerability": {
                "id": "GHSA-xxxx-yyyy-zzzz",
                "namespace": "github:language:java",
                "dataSource": "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
                "description": raw_match["vulnerability"]["description"],
            }
        }
        is_fp_ghsa, _ = is_nvd_advisory_version_false_positive("9.0.102", ghsa_match)
        self.assertFalse(is_fp_ghsa)


class TestJavaPrefixPrecisionAndApplicabilityGuardrail(unittest.TestCase):
    def test_commons_lang3_import_does_not_bleed_into_commons_compress(self) -> None:
        self.assertEqual(_java_package_prefixes("org.apache.commons", "commons-compress"), ("org.apache.commons.compress",))
        self.assertEqual(_java_package_prefixes("org.apache.commons", "commons-pool2"), ("org.apache.commons.pool2",))
        self.assertEqual(_java_package_prefixes("org.apache.commons", "commons-math3"), ("org.apache.commons.math3",))
        self.assertEqual(_java_package_prefixes("org.apache.commons", "commons-email"), ("org.apache.commons.mail",))
        # Unknown artifact under umbrella org.apache.commons must NOT fall back to bare org.apache.commons
        self.assertEqual(_java_package_prefixes("org.apache.commons", "commons-imaging"), ("org.apache.commons.imaging",))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "Demo.java"
            src.write_text(
                "import org.apache.commons.lang3.StringUtils;\npublic class Demo {}\n",
                encoding="utf-8",
            )
            coords = {
                "org.apache.commons/commons-lang3@3.12.0": "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
                "org.apache.commons/commons-compress@1.19": "pkg:maven/org.apache.commons/commons-compress@1.19",
                "org.apache.commons/commons-pool2@2.9.0": "pkg:maven/org.apache.commons/commons-pool2@2.9.0",
            }
            res = _collect_java_static_imports(root, [src], coords, {})
            self.assertIn("pkg:maven/org.apache.commons/commons-lang3@3.12.0", res["uses"])
            self.assertNotIn("pkg:maven/org.apache.commons/commons-compress@1.19", res["uses"])
            self.assertNotIn("pkg:maven/org.apache.commons/commons-pool2@2.9.0", res["uses"])

    def test_windows_installer_and_webflux_under_mvc_allow_ai_downgrade(self) -> None:
        win_summary = {
            "cve_id": "CVE-2025-49124",
            "package": "org.apache.tomcat.embed/tomcat-embed-core",
            "severity": "HIGH",
            "title": "CVE-2025-49124 in tomcat-embed-core@9.0.102",
            "description": "Untrusted Search Path vulnerability in Apache Tomcat installer for Windows using icacls.exe.",
            "intel": {"in_kev": False},
            "source_evidence": {"is_direct": True, "uses": [], "purl": "pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@9.0.102"},
        }
        inapp, _ = detect_inapplicable_context(win_summary)
        self.assertTrue(inapp)
        prio, _reason, adjusted = enforce_zero_fn_guardrail(win_summary, "P3", "仅限 Windows 安装器，Linux/嵌入式服务不适用")
        self.assertEqual(prio, "P3")
        self.assertFalse(adjusted)

        # spring-boot-devtools is dev-only tooling, not a core runtime package
        self.assertFalse(is_core_runtime_package("org.springframework.boot/spring-boot-devtools"))
        devtools_summary = {
            "cve_id": "CVE-2026-40972",
            "package": "org.springframework.boot/spring-boot-devtools",
            "severity": "HIGH",
            "title": "CVE-2026-40972 in spring-boot-devtools@2.5.15",
            "description": "Spring Boot DevTools remote secret comparison is vulnerable to timing attacks",
            "intel": {"in_kev": False},
            "source_evidence": {"is_direct": True, "uses": [], "purl": "pkg:maven/org.springframework.boot/spring-boot-devtools@2.5.15"},
        }
        inapp_dt, _ = detect_inapplicable_context(devtools_summary)
        self.assertTrue(inapp_dt)
        prio_dt, _, adj_dt = enforce_zero_fn_guardrail(devtools_summary, "P3", "开发期专用组件")
        self.assertEqual(prio_dt, "P3")
        self.assertFalse(adj_dt)

        # WebSocket CVE with websocket_entries=0 and 0 uses allows downgrade to P2/P3
        ws_summary = {
            "cve_id": "CVE-2026-136824",
            "package": "org.apache.tomcat.embed/tomcat-embed-websocket",
            "severity": "CRITICAL",
            "title": "CVE-2026-136824 in tomcat-embed-websocket@9.0.102",
            "description": "Vulnerability in Apache Tomcat when processing WebSocket messages using permessage-deflate.",
            "intel": {"in_kev": False},
            "source_evidence": {"is_direct": False, "uses": [], "purl": "pkg:maven/org.apache.tomcat.embed/tomcat-embed-websocket@9.0.102"},
        }
        prio_ws, _, adj_ws = enforce_zero_fn_guardrail(
            ws_summary, "P2", "websocket_entries=0", application_context={"websocket_entries": 0}
        )
        self.assertEqual(prio_ws, "P2")
        self.assertFalse(adj_ws)
        # If websocket_entries > 0, guardrail MUST still protect P0
        prio_ws_active, _, adj_ws_active = enforce_zero_fn_guardrail(
            ws_summary, "P2", "attempted downgrade", application_context={"websocket_entries": 2}
        )
        self.assertEqual(prio_ws_active, "P0")
        self.assertTrue(adj_ws_active)

        # Embedded Tomcat disabled-by-default CGI/WebDAV/AJP/h2c allows downgrade (when not KEV)
        ajp_summary = {
            "cve_id": "CVE-2026-78383",
            "package": "org.apache.tomcat.embed/tomcat-embed-core",
            "severity": "HIGH",
            "title": "CVE-2026-78383 in tomcat-embed-core@9.0.102",
            "description": "Apache Tomcat allows an unauthenticated AJP request to pin an AJP processing thread leading to DoS.",
            "intel": {"in_kev": False},
            "source_evidence": {"is_direct": False, "uses": [], "purl": "pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@9.0.102"},
        }
        prio_ajp, _, adj_ajp = enforce_zero_fn_guardrail(ajp_summary, "P2", "嵌入式 Tomcat 默认未启用 AJP")
        self.assertEqual(prio_ajp, "P2")
        self.assertFalse(adj_ajp)

        h2c_summary = {
            "cve_id": "CVE-2026-135103",
            "package": "org.apache.tomcat.embed/tomcat-embed-core",
            "severity": "HIGH",
            "title": "CVE-2026-135103 in tomcat-embed-core@9.0.102",
            "description": "Allocation of Resources Without Limits or Throttling during h2c connection preface parsing in Apache Tomcat.",
            "intel": {"in_kev": False},
            "source_evidence": {"is_direct": False, "uses": [], "purl": "pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@9.0.102"},
        }
        inapp_h2c, _ = detect_inapplicable_context(h2c_summary)
        self.assertTrue(inapp_h2c)
        prio_h2c, _, adj_h2c = enforce_zero_fn_guardrail(h2c_summary, "P2", "嵌入式 Tomcat 默认关闭 h2c")
        self.assertEqual(prio_h2c, "P2")
        self.assertFalse(adj_h2c)
        # KEV must still override even for h2c
        h2c_kev = {**h2c_summary, "intel": {"in_kev": True}}
        prio_h2c_kev, _, adj_h2c_kev = enforce_zero_fn_guardrail(h2c_kev, "P2", "attempted downgrade")
        self.assertEqual(prio_h2c_kev, "P1")
        self.assertTrue(adj_h2c_kev)

        webflux_summary = {
            "cve_id": "CVE-2025-88888",
            "package": "org.springframework/spring-web",
            "severity": "HIGH",
            "title": "CVE-2025-88888 in spring-web@5.3.39",
            "description": "Spring WebFlux applications serving static resources via RouterFunctions are vulnerable to path traversal.",
            "intel": {"in_kev": False},
            "source_evidence": {"is_direct": True, "uses": [], "purl": "pkg:maven/org.springframework/spring-web@5.3.39"},
        }
        mvc_sbom = {"org.springframework/spring-webmvc", "org.springframework/spring-web"}
        inapp_wf, _ = detect_inapplicable_context(webflux_summary, sbom_component_names=mvc_sbom)
        self.assertTrue(inapp_wf)
        prio_wf, _reason_wf, adjusted_wf = enforce_zero_fn_guardrail(
            webflux_summary, "P2", "项目为 Spring MVC 未启用 WebFlux", sbom_component_names=mvc_sbom
        )
        self.assertEqual(prio_wf, "P2")
        self.assertFalse(adjusted_wf)

        # If SBOM actually includes spring-webflux, guardrail must still protect P1
        wf_sbom = {"org.springframework/spring-webmvc", "org.springframework/spring-webflux"}
        inapp_wf2, _ = detect_inapplicable_context(webflux_summary, sbom_component_names=wf_sbom)
        self.assertFalse(inapp_wf2)
        prio_wf2, _reason_wf2, adjusted_wf2 = enforce_zero_fn_guardrail(
            webflux_summary, "P2", "attempted downgrade", sbom_component_names=wf_sbom
        )
        self.assertEqual(prio_wf2, "P1")
        self.assertTrue(adjusted_wf2)


class TestMavenFamilyCveDedup(unittest.TestCase):
    def test_cross_source_and_sibling_maven_artifacts_dedup_preferring_ghsa(self) -> None:
        try:
            from sqlalchemy import create_engine
            from sqlalchemy.orm import sessionmaker
            from backend.db.models import Base, Project, ProjectSBOM, SBOMComponent, SCAVulnerability
            from backend.services.sbom_service import run_grype_on_sbom
        except ImportError:
            self.skipTest("sqlalchemy not installed on host")

        from unittest import mock

        engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)
        db = Session()
        try:
            proj = Project(name="maven_family_dedup_unit", project_type="source")
            db.add(proj)
            db.flush()
            sbom = ProjectSBOM(project_id=proj.id, format="cyclonedx", raw_sbom=json.dumps({"bomFormat": "CycloneDX", "components": []}))
            db.add(sbom)
            db.flush()
            c_core = SBOMComponent(sbom_id=sbom.id, name="org.apache.tomcat.embed/tomcat-embed-core", version="9.0.102", purl="pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@9.0.102")
            c_ws = SBOMComponent(sbom_id=sbom.id, name="org.apache.tomcat.embed/tomcat-embed-websocket", version="9.0.102", purl="pkg:maven/org.apache.tomcat.embed/tomcat-embed-websocket@9.0.102")
            db.add_all([c_core, c_ws])
            db.commit()

            # Simulate Grype returning NVD CRITICAL on websocket + GHSA HIGH on core for same CVE-2026-42498
            # PLUS NVD false-positive CVE-2026-32990 on 9.0.102
            fake_findings = [
                {
                    "cve_id": "CVE-2026-42498",
                    "severity": "CRITICAL",
                    "package_name": "org.apache.tomcat.embed/tomcat-embed-websocket",
                    "package_version": "9.0.102",
                    "raw_json": json.dumps({
                        "artifact": {"name": "org.apache.tomcat.embed/tomcat-embed-websocket", "version": "9.0.102", "purl": c_ws.purl},
                        "vulnerability": {
                            "id": "CVE-2026-42498",
                            "namespace": "nvd:language:java",
                            "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-42498",
                            "severity": "Critical",
                            "epss": [{"cve": "CVE-2026-42498", "epss": 0.42, "percentile": 0.91}],
                            "fix": {"versions": ["9.0.118"]},
                        },
                    }),
                },
                {
                    "cve_id": "CVE-2026-42498",
                    "advisory_id": "GHSA-fv25-8xcx-gqjc",
                    "severity": "HIGH",
                    "package_name": "org.apache.tomcat.embed/tomcat-embed-core",
                    "package_version": "9.0.102",
                    "raw_json": json.dumps({
                        "artifact": {"name": "org.apache.tomcat.embed/tomcat-embed-core", "version": "9.0.102", "purl": c_core.purl},
                        "vulnerability": {
                            "id": "GHSA-fv25-8xcx-gqjc",
                            "namespace": "github:language:java",
                            "dataSource": "https://github.com/advisories/GHSA-fv25-8xcx-gqjc",
                            "severity": "High",
                            "fix": {"versions": ["9.0.118"]},
                        },
                        "relatedVulnerabilities": [{"id": "CVE-2026-42498"}],
                    }),
                },
                {
                    "cve_id": "CVE-2026-32990",
                    "severity": "MEDIUM",
                    "package_name": "org.apache.tomcat.embed/tomcat-embed-core",
                    "package_version": "9.0.102",
                    "raw_json": json.dumps({
                        "artifact": {"name": "org.apache.tomcat.embed/tomcat-embed-core", "version": "9.0.102", "purl": c_core.purl},
                        "vulnerability": {
                            "id": "CVE-2026-32990",
                            "namespace": "nvd:language:java",
                            "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-32990",
                            "severity": "Medium",
                            "description": "This issue affects Apache Tomcat: from 9.0.113 through 9.0.115.",
                        },
                    }),
                },
            ]

            class FakePlugin:
                def is_available(self):
                    return True

                async def scan(self, *args, **kwargs):
                    return fake_findings

            with mock.patch("backend.tools.tool_registry.get", return_value=FakePlugin()), \
                 mock.patch("backend.tools.register_default_plugins"):
                summary = asyncio.run(run_grype_on_sbom(db, sbom.id))

            vulns = db.query(SCAVulnerability).filter_by(sbom_id=sbom.id).all()
            # CVE-2026-32990 filtered; CVE-2026-42498 collapsed to 1 row preferring GHSA HIGH
            self.assertEqual(len(vulns), 1)
            v = vulns[0]
            self.assertEqual(v.cve_id, "CVE-2026-42498")
            self.assertEqual(v.advisory_id, "GHSA-fv25-8xcx-gqjc")
            self.assertEqual(v.severity, "HIGH")
            rm = json.loads(v.raw_match)
            self.assertEqual(len(rm["liansec_affected_components"]), 2)
            self.assertEqual(set(rm["liansec_severities"]), {"HIGH", "CRITICAL"})
            self.assertEqual(summary["total"], 1)
        finally:
            db.close()


class TestSastXmlSlicingMergeAndTimeoutRetry(unittest.TestCase):
    def test_mybatis_xml_slicer_includes_mapper_header_and_select_opening_tag(self) -> None:
        xml_lines = [
            '<?xml version="1.0" encoding="UTF-8" ?>',
            '<mapper namespace="com.example.SysUserMapper">',
            '    <resultMap type="SysUser" id="SysUserResult">',
            '        <result property="password" column="password" />',
            '    </resultMap>',
            '    <sql id="selectUserVo">',
            '        select u.user_id, u.user_name, u.password',
            '        from sys_user u',
            '    </sql>',
            '    <select id="selectUserByUserName" parameterType="String" resultMap="SysUserResult">',
            '        <include refid="selectUserVo"/>',
            '        where u.user_name = #{userName}',
            '    </select>',
            '</mapper>',
        ]
        source = "\n".join(xml_lines)
        # Anchor on line 7 (u.password inside <sql id="selectUserVo">)
        sel = slice_xml_context(source, xml_lines, 7)
        self.assertIn(2, sel)  # <mapper namespace=...>
        self.assertIn(6, sel)  # <sql id="selectUserVo">
        self.assertIn(9, sel)  # </sql>

        # Anchor on line 12 inside <select id="selectUserByUserName">
        sel2 = slice_xml_context(source, xml_lines, 12)
        self.assertIn(2, sel2)
        self.assertIn(10, sel2)  # <select id="selectUserByUserName"...>
        self.assertIn(13, sel2)  # </select>

    def test_java_entity_field_and_getter_are_paired_in_slice(self) -> None:
        java_lines = [
            "public class SysUser {",
            "    private Long userId;",
            "    /** 密码 */",
            "    private String password;",
            "    // ... filler ...",
            *[f"    private String f{i};" for i in range(1, 25)],
            "    /**",
            "     * 获取密码",
            "     */",
            "    public String getPassword() {",
            "        return password;",
            "    }",
            "}",
        ]
        source = "\n".join(java_lines)
        # Anchor on field line 4 -> must also pull in getPassword() + Javadoc
        sel_from_field = slice_brace_language_context(source, java_lines, 4, ".java")
        getter_line = next(i for i, l in enumerate(java_lines, 1) if "getPassword()" in l)
        self.assertIn(4, sel_from_field)
        self.assertIn(getter_line, sel_from_field)

        # Anchor on getter return line -> must also pull in private String password (line 4)
        sel_from_getter = slice_brace_language_context(source, java_lines, getter_line + 1, ".java")
        self.assertIn(4, sel_from_getter)
        self.assertIn(3, sel_from_getter)

    def test_merge_overlapping_config_credential_findings(self) -> None:
        raw = [
            {
                "title": "生产配置明文硬编码数据库与 Druid 密钥",
                "severity": "HIGH",
                "file_path": "application-prod.yml",
                "line_number": 97,
                "cwe_id": "CWE-798",
                "source_anchors": [{"file": "application-prod.yml", "line": 97, "role": "effect", "quote": "password: db"}],
                "supporting_claims": ["claim db"],
            },
            {
                "title": "各环境配置文件明文硬编码 Redis 与 Swagger 口令",
                "severity": "HIGH",
                "file_path": "application-prod.yml",
                "line_number": 99,
                "cwe_id": "CWE-312",
                "source_anchors": [{"file": "application-prod.yml", "line": 99, "role": "effect", "quote": "password: redis"}],
                "supporting_claims": ["claim redis"],
            },
            {
                "title": "JWT 签名密钥硬编码为弱口令",
                "severity": "LOW",
                "file_path": "application-prod.yml",
                "line_number": 159,
                "cwe_id": "CWE-321",
                "source_anchors": [{"file": "application-prod.yml", "line": 159, "role": "effect", "quote": "secret: abc"}],
                "supporting_claims": ["claim jwt"],
            },
            {
                "title": "SQL 注入",
                "severity": "CRITICAL",
                "file_path": "UserMapper.xml",
                "line_number": 20,
                "cwe_id": "CWE-89",
                "source_anchors": [],
                "supporting_claims": [],
            },
        ]
        merged = merge_overlapping_findings(raw)
        # The 3 hardcoded-secret findings in application-prod.yml collapse to 1; SQLi stays untouched
        self.assertEqual(len(merged), 2)
        cfg_finding = next(f for f in merged if f["file_path"] == "application-prod.yml")
        self.assertEqual(cfg_finding["severity"], "HIGH")
        self.assertEqual(len(cfg_finding["source_anchors"]), 3)
        self.assertEqual(len(cfg_finding["supporting_claims"]), 3)
        self.assertIn("JWT 签名密钥", cfg_finding["description"])

    def test_single_item_review_timeout_retries_automatically_once(self) -> None:
        reviews = [{
            "title": "大小写绕过登录失败锁定",
            "status": "待复核",
            "anchors": [{"file": "SysPasswordService.java", "line": 39, "matched": True, "role": "effect"}],
            "red_claims": ["使用原始用户名作为 Redis 键"],
            "flow_paths": [],
            "source_context": [{"file": "SysPasswordService.java", "line": 39, "quote": "redisCache.getCacheObject(getCacheKey(username));"}],
            "defense_analysis": "none",
        }]
        attempts = 0

        async def flaky_run_round(prompt, work, max_turns, timeout, *, evidence_only=False):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise asyncio.TimeoutError("first attempt timed out")
            packet = json.loads(prompt.split("材料：", 1)[1])
            rows = [{
                "id": item["id"],
                "arguments": [{"claim_id": 0, "outcome": "支持", "reason": "ok on retry", "refs": [0]}],
                "counterevidence": "none",
            } for item in packet]
            return {
                "returncode": 0,
                "stdout": json.dumps({"type": "result", "subtype": "success", "is_error": False, "structured_output": {"reviews": rows}}),
                "stderr": "",
                "hit_max_turns": False,
            }

        asyncio.run(independent_review(reviews, flaky_run_round, deadline=None, concurrency=1, per_call_timeout=60))
        self.assertEqual(attempts, 2)
        self.assertEqual(reviews[0]["status"], "支持")

    def test_phase0_excludes_pom_crowding_and_entries_discover_advice_and_prod_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Dependency manifest mentioning swagger must NOT crowd out application-prod.yml
            (root / "pom.xml").write_text("<project><artifactId>knife4j-spring-boot-starter</artifactId></project>", encoding="utf-8")
            (root / "GlobalExceptionHandler.java").write_text(
                "import org.springframework.web.bind.annotation.RestControllerAdvice;\n"
                "@RestControllerAdvice\n"
                "public class GlobalExceptionHandler {}\n",
                encoding="utf-8",
            )
            (root / "SecurityConfig.java").write_text(
                "import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;\n"
                "@EnableWebSecurity\n"
                "public class SecurityConfig { void cfg() { http.permitAll(); } }\n",
                encoding="utf-8",
            )
            (root / "application-prod.yml").write_text(
                "knife4j:\n  enable: true\n  production: false\nxss:\n  urlPatterns: /system/*,/monitor/*\n",
                encoding="utf-8",
            )

            entries = collect_entries(root)
            entry_files = {item["file"] for item in entries["items"]}
            self.assertIn("GlobalExceptionHandler.java", entry_files)
            self.assertIn("SecurityConfig.java", entry_files)
            self.assertIn("application-prod.yml", entry_files)

            profile = build_architecture_profile(root, entries_report=entries)
            flag_files = {f for item in profile["config_flags"] for f in item["files"]}
            self.assertIn("application-prod.yml", flag_files)
            self.assertNotIn("pom.xml", flag_files)
            self.assertIn("application-prod.yml", profile["security_config_files"])
            self.assertIn("GlobalExceptionHandler.java", profile["security_config_files"])
            self.assertIn("SecurityConfig.java", profile["security_config_files"])
            # Config/advice entries must NOT inflate http_entries
            self.assertEqual(profile["exposure"]["http_entries"], 0)
            self.assertGreaterEqual(profile["exposure"]["config_reads"], 3)

    def test_config_entry_category_bucketing_keeps_late_xss_url_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Many Druid/password/Knife4j lines appear BEFORE xss.urlPatterns
            cfg_lines = [
                "spring:",
                "  datasource:",
                "    druid:",
                "      stat-view-servlet:",
                "        enabled: true",
                "        login-username: admin",
                "        login-password: secret1",
                "      web-stat-filter:",
                "        enabled: true",
                "  redis:",
                "    password: secret2",
                "token:",
                "  secret: weak-jwt-secret",
                "knife4j:",
                "  enable: true",
                "  production: false",
                "swagger:",
                "  enabled: true",
                "xss:",
                "  enabled: true",
                "  urlPatterns: /system/*,/monitor/*,/tool/*",
            ]
            (root / "application-prod.yml").write_text("\n".join(cfg_lines) + "\n", encoding="utf-8")

            entries = collect_entries(root)
            prod_items = [item for item in entries["items"] if item["file"] == "application-prod.yml"]
            bases = {item["basis"] for item in prod_items}
            xss_line = cfg_lines.index("  urlPatterns: /system/*,/monitor/*,/tool/*") + 1
            self.assertTrue(any("XSS过滤范围" in b for b in bases), f"missing XSS category in {bases}")
            self.assertIn(xss_line, {item["line"] for item in prod_items})
            # Exposure classifier still treats categorized config entries as config_reads, not http_entries
            profile = build_architecture_profile(root, entries_report=entries)
            self.assertEqual(profile["exposure"]["http_entries"], 0)
            self.assertEqual(profile["exposure"]["config_reads"], len(prod_items))

    def test_claim_count_mismatch_triggers_focused_correction_retry(self) -> None:
        reviews = [{
            "title": "任意 BPMN 流程部署导致 RCE",
            "status": "待复核",
            "anchors": [{"file": "FlowDefinitionServiceImpl.java", "line": 132, "matched": True, "role": "sink"}],
            "red_claims": ["完整主张", "环节1", "环节2"],
            "flow_paths": [],
            "source_context": [{"file": "FlowDefinitionServiceImpl.java", "line": 132, "quote": "repositoryService.createDeployment().deploy();"}],
            "defense_analysis": "none",
        }]
        attempts = 0
        saw_retry_banner = False
        saw_required_ids = None

        async def schema_flaky_run_round(prompt, work, max_turns, timeout, *, evidence_only=False):
            nonlocal attempts, saw_retry_banner, saw_required_ids
            attempts += 1
            if "【格式纠偏重试】" in prompt:
                saw_retry_banner = True
            packet = json.loads(prompt.split("材料：", 1)[1])
            saw_required_ids = packet[0].get("required_claim_ids")
            if attempts < 3:
                # Simulate model collapsing 3 claims into 1 argument on attempts 1 and 2
                rows = [{
                    "id": packet[0]["id"],
                    "arguments": [{"claim_id": 0, "outcome": "支持", "reason": "collapsed", "refs": [0]}],
                    "counterevidence": "none",
                }]
            else:
                rows = [{
                    "id": packet[0]["id"],
                    "arguments": [
                        {"claim_id": cid, "outcome": "支持", "reason": f"verified {cid}", "refs": [0]}
                        for cid in packet[0]["required_claim_ids"]
                    ],
                    "counterevidence": "none",
                }]
            return {
                "returncode": 0,
                "stdout": json.dumps({"type": "result", "subtype": "success", "is_error": False, "structured_output": {"reviews": rows}}),
                "stderr": "",
                "hit_max_turns": False,
            }

        asyncio.run(independent_review(reviews, schema_flaky_run_round, deadline=None, concurrency=1, per_call_timeout=60))
        self.assertEqual(attempts, 3)
        self.assertTrue(saw_retry_banner)
        self.assertEqual(saw_required_ids, [0, 1, 2])
        self.assertEqual(reviews[0]["status"], "支持")

    def test_adjudicate_tier2_core_chain_support_and_refutation_guard(self) -> None:
        candidate = {
            "id": 0,
            "claims": ["整体主张", "入口无注解", "调用服务", "敏感返回", "外围Mapper"],
            "anchors": [
                {"file": "A.java", "line": 10, "matched": True, "role": "input"},
                {"file": "A.java", "line": 20, "matched": True, "role": "effect"},
            ],
            "flow_paths": [],
            "source_context": [
                {"file": "A.java", "line": 10, "quote": "@GetMapping"},
                {"file": "A.java", "line": 20, "quote": "return secret;"},
            ],
        }
        # 1) Main supported + 3/4 (75%) sub-claims supported + 2 co-cited matched anchors + 0 refutations -> 支持(中)
        review_t2 = {"title": "整体主张", "anchors": candidate["anchors"], "status": "待复核"}
        row_t2 = {
            "counterevidence": "未提供 Mapper XML 全文",
            "arguments": [
                {"claim_id": 0, "outcome": "支持", "reason": "核心链路成立", "refs": [0, 1]},
                {"claim_id": 1, "outcome": "支持", "reason": "ok", "refs": [0]},
                {"claim_id": 2, "outcome": "支持", "reason": "ok", "refs": [0]},
                {"claim_id": 3, "outcome": "支持", "reason": "ok", "refs": [1]},
                {"claim_id": 4, "outcome": "证据不足", "reason": "未见 XML", "refs": []},
            ],
        }
        self.assertIsNone(adjudicate(review_t2, candidate, row_t2))
        self.assertEqual(review_t2["status"], "支持")
        self.assertEqual(review_t2["confidence"], "中")
        self.assertEqual(review_t2["adjudicated_claims"][0]["outcome"], "支持")

        # 2) Any single 反证成立 MUST still immediately refute the finding (zero-FP guard)
        review_refute = {"title": "整体主张", "anchors": candidate["anchors"], "status": "待复核"}
        row_refute = {
            "counterevidence": "存在拦截器",
            "arguments": [
                {"claim_id": 0, "outcome": "支持", "reason": "ok", "refs": [0, 1]},
                {"claim_id": 1, "outcome": "支持", "reason": "ok", "refs": [0]},
                {"claim_id": 2, "outcome": "支持", "reason": "ok", "refs": [0]},
                {"claim_id": 3, "outcome": "支持", "reason": "ok", "refs": [1]},
                {"claim_id": 4, "outcome": "反证成立", "reason": "实际有 @JsonIgnore", "refs": [1]},
            ],
        }
        self.assertIsNone(adjudicate(review_refute, candidate, row_refute))
        self.assertEqual(review_refute["status"], "反证成立")
        self.assertEqual(review_refute["confidence"], "低")

        # 3) Low sub-claim support (<70%, e.g. 2/4 = 50%) stays 部分成立 and downgrades claim 0
        review_low = {"title": "整体主张", "anchors": candidate["anchors"], "status": "待复核"}
        row_low = {
            "counterevidence": "多项缺失",
            "arguments": [
                {"claim_id": 0, "outcome": "支持", "reason": "尝试支持", "refs": [0, 1]},
                {"claim_id": 1, "outcome": "支持", "reason": "ok", "refs": [0]},
                {"claim_id": 2, "outcome": "支持", "reason": "ok", "refs": [1]},
                {"claim_id": 3, "outcome": "证据不足", "reason": "missing", "refs": []},
                {"claim_id": 4, "outcome": "证据不足", "reason": "missing", "refs": []},
            ],
        }
        self.assertIsNone(adjudicate(review_low, candidate, row_low))
        self.assertEqual(review_low["status"], "部分成立")
        self.assertEqual(review_low["adjudicated_claims"][0]["outcome"], "证据不足")

    def test_persist_scan_finding_dicts_prunes_absorbed_streamed_duplicates(self) -> None:
        try:
            from sqlalchemy import create_engine
            from sqlalchemy.orm import sessionmaker
            from backend.db.models import Base, Project, ScanFinding, ScanTask
            from backend.tasks.scan_task import _persist_scan_finding_dicts
        except ImportError:
            self.skipTest("sqlalchemy not installed on host")

        engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)
        db = Session()
        try:
            proj = Project(name="dedup_persist_unit", project_type="source")
            db.add(proj)
            db.flush()
            task = ScanTask(project_id=proj.id, scan_type="sast", status="running")
            db.add(task)
            db.flush()
            # Streamed pre-merge DB rows: winner + absorbed duplicate + user-marked FP on same file
            f_win = ScanFinding(
                scan_task_id=task.id, source="ai", title="全局异常处理器回显原始消息",
                severity="MEDIUM", file_path="GlobalExceptionHandler.java", line_number=98,
                cwe_id="CWE-209", description="short desc",
            )
            f_dup = ScanFinding(
                scan_task_id=task.id, source="ai", title="全局异常处理器泄露内部异常细节",
                severity="MEDIUM", file_path="GlobalExceptionHandler.java", line_number=98,
                cwe_id="CWE-209", description="dup desc",
            )
            f_fp = ScanFinding(
                scan_task_id=task.id, source="ai", title="人工已标误报项",
                severity="LOW", file_path="GlobalExceptionHandler.java", line_number=50,
                cwe_id="CWE-209", is_fp=True, fp_source="manual",
            )
            db.add_all([f_win, f_dup, f_fp])
            db.commit()

            final_findings = [{
                "source": "ai",
                "title": "全局异常处理器回显原始消息",
                "severity": "MEDIUM",
                "file_path": "GlobalExceptionHandler.java",
                "line_number": 98,
                "cwe_id": "CWE-209",
                "description": "short desc\n\n[合并同文件同根因发现 (line 98)]: 全局异常处理器泄露内部异常细节",
            }]
            reviews = [{"file": "GlobalExceptionHandler.java", "line": 98, "title": "全局异常处理器回显原始消息", "status": "支持"}]
            _persist_scan_finding_dicts(db, task, final_findings, workspace_dir=None, reviews=reviews)
            db.commit()

            remaining = db.query(ScanFinding).filter_by(scan_task_id=task.id).all()
            titles = {r.title for r in remaining}
            self.assertIn("全局异常处理器回显原始消息", titles)
            self.assertNotIn("全局异常处理器泄露内部异常细节", titles)
            self.assertIn("人工已标误报项", titles)
            winner_row = next(r for r in remaining if r.title == "全局异常处理器回显原始消息")
            self.assertIn("[合并同文件同根因发现", winner_row.description)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
