"""Bind Maven binary method references to the SBOM produced from this workspace."""
import os
import json
import re
import subprocess
import tempfile
import zipfile
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote


def advisory_snapshot(purls):
    """Read the operator's offline mapping once per SBOM, outside the scanned tree."""
    path = os.environ.get("SCA_JAVA_ADVISORY_MAP")
    if not path:
        return {"status": "not_configured", "packages": {}}
    try:
        if not Path(path).is_absolute():
            raise ValueError("absolute catalog path required")
        with open(path, "rb") as stream:
            raw = stream.read(2 * 1024**2 + 1)
        if len(raw) > 2 * 1024**2:
            raise ValueError("catalog too large")
        catalog = json.loads(raw)
        if not isinstance(catalog, dict) or catalog.get("schema") != 1 or not isinstance(catalog.get("packages"), dict):
            raise ValueError("invalid catalog")
        packages = {}
        for purl in purls:
            for advisory, record in catalog["packages"].get(purl, {}).items():
                source, targets = record["source"], record["targets"]
                if not (isinstance(source, str) and source.strip() and isinstance(targets, list)
                        and targets and all(isinstance(t, str) and re.fullmatch(r"[^#\s]+#[^#(]+\([^()]*\)", t) for t in targets)):
                    raise ValueError("invalid mapping")
                packages.setdefault(purl, {})[advisory] = {"source": source, "targets": targets}
        return {"status": "available", "packages": packages}
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return {"status": "invalid_catalog", "packages": {}}


def java_advisory_assessment(evidence, purl, advisory):
    catalog = evidence.get("advisories") or {}
    record = catalog.get("packages", {}).get(purl, {}).get(advisory)
    result = {"status": "unknown", "runtime": "unverified"}
    if not record:
        if catalog.get("status") == "invalid_catalog":
            return {**result, "reason": "本次扫描无法读取有效的本地公告映射文件。"}
        return {**result, "reason": "本次清单缺少有效的公告与组件版本功能映射。"}
    result.update(record)
    uses = evidence.get("uses", {}).get(purl, [])
    matches = [site for site in uses if site["target"] in record["targets"]]
    if matches and evidence.get("status") == "analyzed":
        return {**result, "status": "affected_call", "matches": matches,
                "reason": "源码调用与公告映射的函数签名一致。"}
    if (evidence.get("status") != "analyzed" or purl not in evidence.get("indexed", [])
            or purl in evidence.get("limited", [])):
        return {**result, "reason": "缺少完整的源码、版本符号或调用记录。"}
    if uses:
        return {**result, "status": "other_calls", "reason": "已解析的直接调用仅命中组件的其他函数。"}
    return {**result, "status": "component_only", "reason": "清单含此版本，在已解析源码中未观察到直接调用。"}


_JAVA_KNOWN_PREFIXES = {
    "com.alibaba/fastjson": ("com.alibaba.fastjson",),
    "com.alibaba.fastjson2/fastjson2": ("com.alibaba.fastjson2",),
    "org.apache.logging.log4j/log4j-core": ("org.apache.logging.log4j",),
    "org.apache.logging.log4j/log4j-api": ("org.apache.logging.log4j",),
    "org.apache.logging.log4j/log4j-to-slf4j": ("org.apache.logging.log4j",),
    "org.apache.shiro/shiro-core": ("org.apache.shiro",),
    "org.apache.shiro/shiro-web": ("org.apache.shiro.web", "org.apache.shiro"),
    "org.apache.shiro/shiro-spring": ("org.apache.shiro.spring", "org.apache.shiro"),
    "commons-collections/commons-collections": ("org.apache.commons.collections",),
    "org.apache.commons/commons-collections4": ("org.apache.commons.collections4",),
    "commons-io/commons-io": ("org.apache.commons.io",),
    "commons-fileupload/commons-fileupload": ("org.apache.commons.fileupload",),
    "commons-beanutils/commons-beanutils": ("org.apache.commons.beanutils",),
    "commons-codec/commons-codec": ("org.apache.commons.codec",),
    "commons-lang/commons-lang": ("org.apache.commons.lang",),
    "org.apache.commons/commons-lang3": ("org.apache.commons.lang3",),
    "org.apache.commons/commons-text": ("org.apache.commons.text",),
    "org.apache.commons/commons-compress": ("org.apache.commons.compress",),
    "org.apache.commons/commons-pool2": ("org.apache.commons.pool2",),
    "org.apache.commons/commons-math3": ("org.apache.commons.math3",),
    "org.apache.commons/commons-email": ("org.apache.commons.mail",),
    "org.apache.commons/commons-dbcp2": ("org.apache.commons.dbcp2",),
    "org.apache.commons/commons-net": ("org.apache.commons.net",),
    "org.apache.commons/commons-configuration2": ("org.apache.commons.configuration2",),
    "org.apache.commons/commons-csv": ("org.apache.commons.csv",),
    "org.apache.commons/commons-vfs2": ("org.apache.commons.vfs2",),
    "org.apache.commons/commons-exec": ("org.apache.commons.exec",),
    "org.apache.commons/commons-digester3": ("org.apache.commons.digester3",),
    "org.apache.commons/commons-cli": ("org.apache.commons.cli",),
    "org.apache.commons/commons-validator": ("org.apache.commons.validator",),
    "org.springframework/spring-web": ("org.springframework.web", "org.springframework.http"),
    "org.springframework/spring-webmvc": ("org.springframework.web.servlet",),
    "org.springframework/spring-webflux": ("org.springframework.web.reactive",),
    "org.springframework/spring-expression": ("org.springframework.expression",),
    "org.springframework/spring-context": ("org.springframework.context",),
    "org.springframework/spring-core": ("org.springframework.core", "org.springframework.util"),
    "org.springframework.security/spring-security-core": ("org.springframework.security.core", "org.springframework.security.access", "org.springframework.security.authentication"),
    "org.springframework.security/spring-security-web": ("org.springframework.security.web",),
    "org.springframework.security/spring-security-config": ("org.springframework.security.config",),
    "org.springframework.data/spring-data-commons": ("org.springframework.data.domain", "org.springframework.data.repository"),
    "org.springframework.data/spring-data-redis": ("org.springframework.data.redis",),
    "org.yaml/snakeyaml": ("org.yaml.snakeyaml",),
    "com.fasterxml.jackson.core/jackson-databind": ("com.fasterxml.jackson.databind",),
    "com.fasterxml.jackson.core/jackson-core": ("com.fasterxml.jackson.core",),
    "com.fasterxml.jackson.core/jackson-annotations": ("com.fasterxml.jackson.annotation",),
    "org.apache.poi/poi": ("org.apache.poi",),
    "org.apache.poi/poi-ooxml": ("org.apache.poi.xssf", "org.apache.poi.xwpf", "org.apache.poi.ooxml", "org.apache.poi"),
    "com.h2database/h2": ("org.h2",),
    "org.postgresql/postgresql": ("org.postgresql",),
    "mysql/mysql-connector-java": ("com.mysql.jdbc", "com.mysql.cj"),
    "com.mysql/mysql-connector-j": ("com.mysql.cj",),
    "org.apache.velocity/velocity": ("org.apache.velocity",),
    "org.apache.velocity/velocity-engine-core": ("org.apache.velocity",),
    "org.apache.tomcat.embed/tomcat-embed-core": ("org.apache.catalina", "org.apache.coyote", "org.apache.tomcat"),
    "org.apache.tomcat.embed/tomcat-embed-websocket": ("org.apache.tomcat.websocket", "javax.websocket", "jakarta.websocket"),
    "org.apache.tomcat.embed/tomcat-embed-el": ("org.apache.el", "javax.el", "jakarta.el"),
    "dom4j/dom4j": ("org.dom4j",),
    "org.dom4j/dom4j": ("org.dom4j",),
    "com.google.guava/guava": ("com.google.common",),
    "com.google.code.gson/gson": ("com.google.gson",),
    "org.jsoup/jsoup": ("org.jsoup",),
    "org.apache.httpcomponents/httpclient": ("org.apache.http",),
    "org.apache.httpcomponents/httpcore": ("org.apache.http",),
    "com.squareup.okhttp3/okhttp": ("okhttp3",),
    "io.netty/netty-all": ("io.netty",),
    "io.netty/netty-handler": ("io.netty.handler",),
    "io.netty/netty-codec-http": ("io.netty.handler.codec.http",),
    "ch.qos.logback/logback-classic": ("ch.qos.logback.classic", "org.slf4j"),
    "ch.qos.logback/logback-core": ("ch.qos.logback.core",),
    "org.slf4j/slf4j-api": ("org.slf4j",),
    "junit/junit": ("org.junit", "junit"),
    "org.junit.jupiter/junit-jupiter-api": ("org.junit.jupiter",),
    "org.mockito/mockito-core": ("org.mockito",),
    "org.hamcrest/hamcrest-core": ("org.hamcrest",),
    "org.xmlunit/xmlunit-core": ("org.xmlunit",),
    "com.jayway.jsonpath/json-path": ("com.jayway.jsonpath",),
    "org.codehaus.groovy/groovy": ("groovy", "org.codehaus.groovy"),
    "org.freemarker/freemarker": ("freemarker",),
    "org.thymeleaf/thymeleaf": ("org.thymeleaf",),
    "org.mybatis/mybatis": ("org.apache.ibatis",),
    "org.hibernate/hibernate-core": ("org.hibernate",),
    "org.hibernate.validator/hibernate-validator": ("org.hibernate.validator", "javax.validation", "jakarta.validation"),
    "com.thoughtworks.xstream/xstream": ("com.thoughtworks.xstream",),
    "org.apache.xmlgraphics/batik-bridge": ("org.apache.batik",),
    "org.apache.struts/struts2-core": ("org.apache.struts2", "com.opensymphony.xwork2"),
    "com.alibaba/druid": ("com.alibaba.druid",),
    "com.zaxxer/HikariCP": ("com.zaxxer.hikari",),
    "redis.clients/jedis": ("redis.clients.jedis",),
    "io.lettuce/lettuce-core": ("io.lettuce.core",),
    "org.apache.zookeeper/zookeeper": ("org.apache.zookeeper",),
    "org.apache.kafka/kafka-clients": ("org.apache.kafka",),
    "com.rabbitmq/amqp-client": ("com.rabbitmq.client",),
    "org.bouncycastle/bcprov-jdk15on": ("org.bouncycastle",),
    "org.bouncycastle/bcprov-jdk18on": ("org.bouncycastle",),
    "io.jsonwebtoken/jjwt": ("io.jsonwebtoken",),
    "com.auth0/java-jwt": ("com.auth0.jwt",),
    "com.nimbusds/nimbus-jose-jwt": ("com.nimbusds",),
}

_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z_][\w.]*(?:\.\*)?)\s*;")
_CLASS_DECL_RE = re.compile(r"\b(?:class|interface|enum|record)\s+([A-Za-z_][\w$]*)")
_POM_DEP_RE = re.compile(r"<dependency\b[^>]*>(.*?)</dependency>", re.DOTALL)
_POM_TAG_RE = lambda tag: re.compile(rf"<{tag}\b[^>]*>\s*([^<]+?)\s*</{tag}>")


def _parse_pom_scopes(root: Path) -> dict[str, str]:
    """Read Maven <scope> for direct dependencies from pom.xml files."""
    scopes: dict[str, str] = {}
    group_re = _POM_TAG_RE("groupId")
    art_re = _POM_TAG_RE("artifactId")
    scope_re = _POM_TAG_RE("scope")
    for pom in sorted(root.rglob("pom.xml"))[:20]:
        if pom.is_symlink() or any(p in {".git", "node_modules", "target", "build"} for p in pom.parts):
            continue
        try:
            if pom.stat().st_size > 2 * 1024 * 1024:
                continue
            text = pom.read_text(encoding="utf-8-sig", errors="replace")
            # Strip XML comments
            text = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
        except OSError:
            continue
        for block in _POM_DEP_RE.findall(text):
            gm = group_re.search(block)
            am = art_re.search(block)
            if not gm or not am:
                continue
            sm = scope_re.search(block)
            scope = sm.group(1).strip().lower() if sm else "compile"
            key = f"{gm.group(1).strip()}/{am.group(1).strip()}"
            # Prefer compile/runtime over test if declared in multiple POMs
            if key not in scopes or (scopes[key] == "test" and scope != "test"):
                scopes[key] = scope
    return scopes


_UMBRELLA_MAVEN_GROUPS = {
    "org.apache.commons",
    "org.springframework",
    "org.springframework.boot",
    "org.springframework.data",
    "org.springframework.cloud",
    "org.springframework.security",
    "org.apache.httpcomponents",
    "org.apache.httpcomponents.client5",
    "com.fasterxml.jackson.core",
    "com.fasterxml.jackson.datatype",
    "com.fasterxml.jackson.dataformat",
    "io.netty",
    "org.eclipse.jetty",
    "jakarta.servlet",
    "javax.servlet",
}


def _java_package_prefixes(group: str, artifact: str) -> tuple[str, ...]:
    """Derive plausible Java package prefixes for a Maven groupId/artifactId."""
    ga = f"{group}/{artifact}"
    if ga in _JAVA_KNOWN_PREFIXES:
        return _JAVA_KNOWN_PREFIXES[ga]
    prefixes: list[str] = []
    if "." in group:
        clean_art = re.sub(r"[^a-z0-9]+", ".", artifact.lower()).strip(".")
        art_parts = [p for p in clean_art.split(".") if p and p not in {"java", "core", "api", "impl", "starter", "spring", "boot", "client", "common", "commons"}]
        if art_parts and not group.lower().endswith("." + art_parts[0]):
            prefixes.append(f"{group}.{art_parts[0]}")
        # Never fall back to a broad umbrella groupId (e.g. org.apache.commons)
        # when an artifact-specific subpackage exists, otherwise imports of
        # commons-lang3 falsely match commons-compress / commons-pool2 / commons-math3.
        if not prefixes or group.lower() not in _UMBRELLA_MAVEN_GROUPS:
            prefixes.append(group)
    else:
        clean_art = re.sub(r"[^a-z0-9]+", ".", artifact.lower()).strip(".")
        if clean_art:
            prefixes.append(f"org.apache.{clean_art}")
            prefixes.append(clean_art)
    return tuple(dict.fromkeys(prefixes))


def _collect_java_static_imports(root: Path, sources: list[Path], coordinates: dict[str, str], meta_by_purl: dict[str, dict]) -> dict:
    """Lightweight static Java import/FQCN scan when compiled dependency JARs are absent."""
    pom_scopes = _parse_pom_scopes(root)
    imports_by_prefix_scan: list[tuple[str, int, str, str]] = []
    for src in sources:
        try:
            if src.stat().st_size > 1024 * 1024:
                continue
            text = src.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        rel = src.relative_to(root).as_posix()
        cls_match = _CLASS_DECL_RE.search(text)
        caller = cls_match.group(1) if cls_match else src.stem
        for lineno, line in enumerate(text.splitlines(), 1):
            m = _IMPORT_RE.match(line)
            if m:
                imports_by_prefix_scan.append((rel, lineno, caller, m.group(1)))

    uses: dict[str, list[dict]] = {}
    packages: dict[str, dict] = {}
    for coordinate, purl in coordinates.items():
        match = re.fullmatch(r"([\w.-]+)/([\w.-]+)@([\w.+-]+)", coordinate)
        if not match:
            continue
        group, artifact, _version = match.groups()
        ga = f"{group}/{artifact}"
        prefixes = _java_package_prefixes(group, artifact)
        matched_sites = []
        for rel, lineno, caller, symbol in imports_by_prefix_scan:
            if any(symbol == pref or symbol.startswith(pref + ".") for pref in prefixes):
                matched_sites.append({
                    "file": rel,
                    "line": lineno,
                    "caller": caller,
                    "target": symbol,
                    "kind": "java_import",
                })
                if len(matched_sites) >= 20:
                    break
        if matched_sites:
            uses[purl] = matched_sites
        comp_meta = meta_by_purl.get(purl, {})
        scope = pom_scopes.get(ga)
        if not scope and (
            artifact.endswith("-test")
            or artifact.startswith(("junit", "mockito", "hamcrest", "assertj", "xmlunit", "jsonassert"))
            or group in {"junit", "org.junit.jupiter", "org.mockito", "org.hamcrest", "org.assertj", "org.xmlunit"}
        ):
            scope = "test"
        only_test_imports = bool(matched_sites) and all(
            "/test/" in ("/" + s["file"].lower()) or s["file"].lower().startswith("src/test/")
            for s in matched_sites
        )
        if only_test_imports and scope in (None, "compile", "transitive"):
            scope = "test"
        packages[purl] = {
            "is_direct": bool(comp_meta.get("is_direct", False)),
            "pom_scope": scope or ("compile" if comp_meta.get("is_direct") else "transitive"),
            "direct_import_count": len(matched_sites),
            "only_in_test_sources": only_test_imports,
            "matched_prefixes": list(prefixes[:3]),
        }
    return {"uses": uses, "packages": packages}


def collect_java_evidence(workspace, components):
    root = Path(workspace).resolve()
    coordinates = {}
    meta_by_purl = {}
    for component in components:
        purl = component.get("purl") or ""
        if purl.startswith("pkg:maven/"):
            coordinate = unquote(purl[10:].split("?")[0].split("#")[0])
            coordinates[coordinate] = purl
            meta_by_purl[purl] = component
    result = {"status": "no_maven_components", "uses": {}, "packages": {}, "files": 0,
              "indexed": [], "limited": [], "advisories": advisory_snapshot(
                  p for p in coordinates.values() if "?" not in p and "#" not in p)}
    if not coordinates:
        return result
    sources, jars = [], []
    for directory, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", ".gradle"})
        for name in sorted(files):
            path = Path(directory, name)
            if path.is_symlink() or any(c in str(path) for c in "\r\n\t"):
                continue
            if name.endswith(".java"):
                sources.append(path)
            elif name.endswith(".jar"):
                jars.append(path)
            if len(sources) > 1500 or len(jars) > 300:
                return {**result, "status": "input_limit"}
    result["files"] = len(sources)
    if not sources:
        return {**result, "status": "no_java_sources"}
    for coordinate in coordinates:
        match = re.fullmatch(r"([\w.-]+)/([\w.-]+)@([\w.+-]+)", coordinate)
        if not match:
            continue
        group, artifact, version = match.groups()
        if any(not part or part in {".", ".."} for part in [*group.split("."), artifact, version]):
            continue
        relative = Path(*group.split("."), artifact, version, f"{artifact}-{version}.jar")
        for cache in (Path("/app/data/.m2/repository"), Path("/usr/share/maven-repo")):
            cached = cache / relative
            if cached.is_file():
                jars.append(cached)
                break
    if len(jars) > 300 or sum(p.stat().st_size for p in jars) > 256 * 1024**2:
        return {**result, "status": "input_limit"}
    # Only index archives with a unique, matching embedded Maven identity.
    owners = defaultdict(set)
    classpath = []
    for jar in jars:
        with zipfile.ZipFile(jar) as archive:
            names = archive.namelist()
            props = [n for n in names if n.startswith("META-INF/maven/") and n.endswith("/pom.properties")]
            if len(props) != 1 or archive.getinfo(props[0]).file_size > 32768:
                continue
            if "META-INF/MANIFEST.MF" in names:
                manifest = archive.getinfo("META-INF/MANIFEST.MF")
                if manifest.file_size > 65536 or b"class-path:" in archive.read(manifest).lower():
                    continue
            fields = dict(line.split("=", 1) for line in archive.read(props[0]).decode("latin1").splitlines() if "=" in line)
            key = "{groupId}/{artifactId}@{version}".format_map(defaultdict(str, fields))
            if key not in coordinates:
                continue
            classpath.append(str(jar))
            if coordinates[key] not in result["indexed"]:
                result["indexed"].append(coordinates[key])
            for name in names:
                if name.endswith(".class") and not name.startswith("META-INF/"):
                    owners[name[:-6].replace("/", ".")].add(coordinates[key])
    if not classpath:
        static_info = _collect_java_static_imports(root, sources, coordinates, meta_by_purl)
        return {
            **result,
            "status": "source_imports_analyzed",
            "uses": static_info["uses"],
            "packages": static_info["packages"],
        }
    with tempfile.TemporaryDirectory() as tmp:
        listing = Path(tmp, "sources")
        listing.write_text("\n".join(map(str, sources)), encoding="utf8")
        run = subprocess.run(["java", "-Xmx384m", str(Path(__file__).with_name("JavaReferences.java")),
                              str(root), str(listing), os.pathsep.join(classpath), tmp],
                             cwd=tmp, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=90, check=True, text=True, encoding="utf8")
    incoming = defaultdict(list)
    external = []
    for line in run.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) == 3 and fields[0] == "STATUS":
            result["status"] = "partial" if int(fields[1]) or int(fields[2]) > 30000 else "analyzed"
        if len(fields) != 6:
            continue
        file, number, caller, target, owner, kind = fields
        site = {"file": file, "line": int(number), "caller": caller, "target": target}
        if kind == "source":
            incoming[target].append(site)
        elif len(owners[owner]) == 1:
            external.append((next(iter(owners[owner])), site))
        else:
            result["limited"].extend(p for p in owners[owner] if p not in result["limited"])
    for purl, site in external:
        uses = result["uses"].setdefault(purl, [])
        if len(uses) < 50:
            uses.append({**site, "callers": incoming[site["caller"]][:8]})
        elif purl not in result["limited"]:
            result["limited"].append(purl)
    return result

