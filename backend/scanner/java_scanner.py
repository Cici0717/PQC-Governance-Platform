"""
Generic Java Ecosystem PQC Static Scanner.
------------------------------------------
Works on ANY local directory or extracted ZIP archive without hardcoding Fineract paths.
Supports:
  - Build systems: Gradle (build.gradle / build.gradle.kts / settings.gradle) & Maven (pom.xml)
  - Source files: Production Java (.java) + generic fallback for Kotlin/Python/JS/Go
  - Core non-Java: .properties, .yml/.yaml, Liquibase/SQL schemas, K8s/Docker/Nginx configs,
    JKS keystores (read-only X.509 metadata parser, never exports private keys), PEM certificates.
  - Noise stripping: .git, build/target/node_modules, src/test, docs, CI scripts.
"""

from __future__ import annotations

import collections
import pathlib
import re
import struct
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


IGNORE_DIRS = {
    ".git", ".svn", ".hg", ".idea", ".vscode", ".gradle", ".mvn",
    "node_modules", "build", "target", "out", "dist", "bin", "__pycache__",
    ".venv", "venv",
}

TEST_DIR_TOKENS = {"test", "tests", "integration-tests", "integrationtest", "bdd", "cucumber", "e2e", "mock", "mocks", "sample", "samples", "example", "examples"}
DOC_EXTS = {".md", ".adoc", ".rst", ".txt", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".pdf", ".docx", ".pptx", ".xlsx", ".ico"}
CONFIG_EXTS = {".properties", ".yml", ".yaml", ".conf", ".env", ".cfg"}
KEYSTORE_EXTS = {".jks", ".p12", ".pfx", ".keystore", ".truststore", ".pem", ".crt", ".cer"}

HEATMAP_COLS = [
    ("API_Controller", "API 入口"),
    ("Command_Handler", "命令 Handler"),
    ("Business_Service", "业务 Service"),
    ("Domain_Entity_Repository", "领域实体/DB"),
    ("Event_Listener", "事件与消息"),
    ("Batch_COB_Job", "批处理/定时"),
    ("Security_Config", "安全与配置"),
    ("Support_DTO_Other", "DTO/校验/支撑"),
    ("NON_JAVA", "核心非Java"),
]

# Crypto discovery patterns aligned with 5 authoritative NIST IR 8547 + CycloneDX 1.6 primitive families
JAVA_CRYPTO_RULES: List[Tuple[str, re.Pattern, str, str, str, bool, str, str]] = [
    ("JCA-SM2", re.compile(r'\b(SM2|SM2Engine|SM2Signer|sm2p256v1)\b', re.I), "数字签名 (Digital Signature · 2031线)", "SM2 (国密非对称)", "1.2.156.10197.1.301", True, "KEY_ESTABLISHMENT_AND_SIG", "APPLICATION_CODE"),
    ("JCA-SM4", re.compile(r'Cipher\.getInstance\s*\(\s*"(SM4[^"]*)"|\b(SM4Engine)\b', re.I), "对称加密 (Symmetric Cipher)", "SM4 (国密对称)", "1.2.156.10197.1.104", False, "SYMMETRIC_ENCRYPTION", "APPLICATION_CODE"),
    ("JCA-SM3", re.compile(r'MessageDigest\.getInstance\s*\(\s*"(SM3)"|\b(SM3Digest)\b', re.I), "杂凑与消息认证 (Hash & MAC)", "SM3 (国密杂凑)", "1.2.156.10197.1.401", False, "KDF_HASH", "APPLICATION_CODE"),
    ("JCA-EC-ED", re.compile(r'(?:KeyPairGenerator|KeyAgreement|Signature)\.getInstance\s*\(\s*"((?:EC|ECDH|ECDSA|Ed25519|Ed448|X25519|X448|SHA\d+withECDSA)[^"]*)"'), "数字签名 (Digital Signature · 2031线)", "EC/EdDSA/X25519", "1.2.840.10045.2.1", True, "KEY_ESTABLISHMENT_AND_SIG", "APPLICATION_CODE"),
    ("JCA-TLS-CTX", re.compile(r'SSLContext\.getInstance\s*\(\s*"([^"]+)"'), "密钥建立 (Key Establishment · 2030线)", "SSLContext", "", True, "KEY_ESTABLISHMENT", "APPLICATION_CODE"),
    ("JCA-KEYPAIR", re.compile(r'KeyPairGenerator\.getInstance\s*\(\s*"([^"]+)"'), "密钥建立 (Key Establishment · 2030线)", "KeyPairGenerator", "1.2.840.113549.1.1.1", True, "KEY_ESTABLISHMENT_AND_SIG", "APPLICATION_CODE"),
    ("JCA-SIG", re.compile(r'Signature\.getInstance\s*\(\s*"([^"]+)"'), "数字签名 (Digital Signature · 2031线)", "Signature", "1.2.840.113549.1.1.11", True, "DIGITAL_SIGNATURE", "APPLICATION_CODE"),
    ("JCA-CIPHER-ASYM", re.compile(r'Cipher\.getInstance\s*\(\s*"(RSA[^"]*)"'), "密钥建立 (Key Establishment · 2030线)", "RSA Cipher", "1.2.840.113549.1.1.1", True, "KEY_ESTABLISHMENT", "APPLICATION_CODE"),
    ("JCA-CIPHER-SYM", re.compile(r'Cipher\.getInstance\s*\(\s*"((?:AES|DES|3DES|DESede|Blowfish|RC4|ChaCha)[^"]*)"'), "对称加密 (Symmetric Cipher)", "Symmetric Cipher", "2.16.840.1.101.3.4.1", False, "SYMMETRIC_ENCRYPTION", "APPLICATION_CODE"),
    ("JCA-KDF", re.compile(r'SecretKeyFactory\.getInstance\s*\(\s*"([^"]+)"'), "密钥派生与随机数 (KDF & DRBG)", "SecretKeyFactory", "1.2.840.113549.1.5.12", False, "KDF_HASH", "APPLICATION_CODE"),
    ("JCA-DIGEST", re.compile(r'MessageDigest\.getInstance\s*\(\s*"([^"]+)"'), "杂凑与消息认证 (Hash & MAC)", "MessageDigest", "2.16.840.1.101.3.4.2.1", False, "KDF_HASH", "APPLICATION_CODE"),
    ("JCA-MAC", re.compile(r'Mac\.getInstance\s*\(\s*"([^"]+)"'), "杂凑与消息认证 (Hash & MAC)", "Mac", "1.2.840.113549.2.9", False, "KDF_HASH", "APPLICATION_CODE"),
    ("JCA-KEYSTORE", re.compile(r'KeyStore\.getInstance\s*\(\s*"([^"]+)"'), "密钥建立 (Key Establishment · 2030线)", "KeyStore", "", True, "KEY_ESTABLISHMENT_AND_SIG", "APPLICATION_CODE"),
    ("SPRING-JWT", re.compile(r'\b(JwtDecoder|JwtEncoder|NimbusJwtDecoder|JWKSource|RSAPublicKey|RSAPrivateKey|SignatureAlgorithm\.RS\d+|SignatureAlgorithm\.ES\d+)\b'), "数字签名 (Digital Signature · 2031线)", "JWT/JWS Signing", "1.2.840.113549.1.1.11", True, "DIGITAL_SIGNATURE", "FRAMEWORK_LIBRARY"),
    ("SPRING-PWD", re.compile(r'\b(BCryptPasswordEncoder|Argon2PasswordEncoder|Pbkdf2PasswordEncoder|DelegatingPasswordEncoder|PasswordEncoder)\b'), "密钥派生与随机数 (KDF & DRBG)", "PasswordEncoder", "", False, "KDF_HASH", "FRAMEWORK_LIBRARY"),
    ("HTTP-TLS-CLIENT", re.compile(r'\b(SSLConnectionSocketFactory|TrustStrategy|X509TrustManager|HostnameVerifier|sslSocketFactory)\b'), "密钥建立 (Key Establishment · 2030线)", "Outbound TLS Client", "", True, "KEY_ESTABLISHMENT", "APPLICATION_CODE"),
    ("MSG-CLOUD-TLS", re.compile(r'\b(SslConfigs\.|ActiveMQSslConnectionFactory|S3Client|AmazonS3ClientBuilder|SASL_SSL)\b'), "密钥建立 (Key Establishment · 2030线)", "DB/MQ/Cloud TLS", "", True, "KEY_ESTABLISHMENT", "INFRA_TRANSPORT"),
]

CONFIG_CRYPTO_RULES: List[Tuple[str, re.Pattern, str, str, str, bool, str]] = [
    ("CFG-SERVER-SSL", re.compile(r'^\s*(?:server\.ssl\.(?:enabled|key-store|protocol|ciphers)|ssl_certificate|ssl_protocols)\s*[:=]\s*(.+)$', re.I), "密钥建立 (Key Establishment · 2030线)", "Inbound Server TLS", "", True, "KEY_ESTABLISHMENT"),
    ("CFG-OAUTH-JWT", re.compile(r'^\s*(?:spring\.security\.oauth2\.|security\.oauth2\.|jwt\.(?:secret|issuer|jwk))\S*\s*[:=]\s*(.+)$', re.I), "数字签名 (Digital Signature · 2031线)", "OAuth2/OIDC Config", "", True, "DIGITAL_SIGNATURE"),
    ("CFG-DB-MQ-SSL", re.compile(r'(?:sslmode\s*=\s*\w+|useSSL\s*=\s*true|SASL_SSL|security\.protocol\s*[:=]\s*SSL|ssl\.truststore)', re.I), "密钥建立 (Key Establishment · 2030线)", "DB/MQ Transport TLS", "", True, "KEY_ESTABLISHMENT"),
    ("CFG-WEAK-ESAPI", re.compile(r'(?:SHA1withDSA|SHA1PRNG|Encryptor\.CipherTransformation\s*=\s*AES/CBC)', re.I), "数字签名 (Digital Signature · 2031线)", "Legacy Crypto Config", "1.2.840.10040.4.3", True, "DIGITAL_SIGNATURE"),
]

CRYPTO_LIB_KEYWORDS = [
    ("bouncycastle", "BouncyCastle 密码提供者 (JCE/PKIX)"),
    ("spring-security-oauth2", "Spring Security OAuth2 / OIDC / JWT"),
    ("spring-security-crypto", "Spring Security 口令哈希与对称加密"),
    ("nimbus-jose-jwt", "Nimbus JOSE + JWT 签名/验签库"),
    ("jjwt", "JJWT 令牌签发与验签库"),
    ("java-jwt", "Auth0 Java-JWT 令牌库"),
    ("okhttp", "OkHttp 出站 HTTPS/TLS 客户端"),
    ("httpclient", "Apache HttpClient 出站 TLS 客户端"),
    ("feign", "OpenFeign HTTP/TLS 客户端"),
    ("netty", "Netty 异步 TLS 传输引擎"),
    ("tomcat", "Tomcat 入站 HTTPS/JSSE 容器"),
    ("undertow", "Undertow 入站 HTTPS/JSSE 容器"),
    ("jetty", "Jetty 入站 HTTPS/JSSE 容器"),
    ("postgresql", "PostgreSQL JDBC TLS 驱动"),
    ("mysql-connector", "MySQL JDBC TLS 驱动"),
    ("mariadb-java-client", "MariaDB JDBC TLS 驱动"),
    ("kafka-clients", "Apache Kafka SASL_SSL 传输客户端"),
    ("activemq", "ActiveMQ SSL 消息传输客户端"),
    ("aws-java-sdk", "AWS SDK HTTPS/TLS 客户端"),
    ("software.amazon.awssdk", "AWS SDK v2 HTTPS/TLS 客户端"),
    ("esapi", "OWASP ESAPI 遗留安全库"),
    ("shiro", "Apache Shiro 认证与加密框架"),
    ("tink", "Google Tink 现代密码敏捷库"),
    ("conscrypt", "Conscrypt BoringSSL JSSE 提供者"),
]


def _is_test_or_noise(rel_posix: str) -> Tuple[bool, str]:
    lower = rel_posix.lower()
    parts = set(lower.split("/"))
    if parts & TEST_DIR_TOKENS or "/src/test/" in f"/{lower}":
        return True, "N1_TEST_AND_BDD"
    ext = pathlib.Path(lower).suffix
    if ext in DOC_EXTS or "/docs/" in f"/{lower}" or lower.startswith("docs/"):
        return True, "N2_DOCS_AND_DIAGRAMS"
    if ".github/" in lower or lower.startswith("scripts/") or ext in {".sh", ".bat", ".cmd", ".ps1"}:
        return True, "N3_CICD_RELEASE_AND_TOOLING"
    return False, ""


def _infer_arch_layer(package_name: str, class_name: str) -> str:
    parts = set(package_name.lower().split("."))
    cn = class_name
    if "api" in parts or "controller" in parts or cn.endswith(("Controller", "ApiResource", "Resource", "Endpoint")):
        return "API_Controller"
    if "handler" in parts or cn.endswith("CommandHandler"):
        return "Command_Handler"
    if "service" in parts or cn.endswith(("Service", "ServiceImpl")):
        return "Business_Service"
    if "domain" in parts or "entity" in parts or "repository" in parts or "dao" in parts or cn.endswith(("Repository", "Entity", "Dao", "Mapper")):
        return "Domain_Entity_Repository"
    if "event" in parts or "listener" in parts or "mq" in parts or "kafka" in parts or cn.endswith(("Listener", "Consumer", "Producer")):
        return "Event_Listener"
    if "job" in parts or "jobs" in parts or "batch" in parts or "cob" in parts or "scheduler" in parts or cn.endswith(("Job", "Tasklet", "Scheduler")):
        return "Batch_COB_Job"
    if "security" in parts or "auth" in parts or "config" in parts or "filter" in parts or cn.endswith(("Config", "Configuration", "Filter", "SecurityConfig")):
        return "Security_Config"
    return "Support_DTO_Other"


def _parse_jks_readonly(path: pathlib.Path) -> Optional[Dict[str, Any]]:
    """Read-only JKS header/entry metadata inspection (never exports private keys)."""
    try:
        data = path.read_bytes()
        if len(data) < 12:
            return None
        magic, version, count = struct.unpack(">III", data[:12])
        if magic != 0xFEEDFEED:
            return None
        aliases: List[str] = []
        pos = 12
        for _ in range(min(count, 20)):
            if pos + 6 > len(data):
                break
            tag = struct.unpack(">I", data[pos:pos + 4])[0]
            pos += 4
            alen = struct.unpack(">H", data[pos:pos + 2])[0]
            pos += 2
            alias = data[pos:pos + alen].decode("utf-8", errors="replace")
            aliases.append(alias)
            pos += alen + 8  # timestamp
            if tag == 1:  # private key entry
                klen = struct.unpack(">I", data[pos:pos + 4])[0]
                pos += 4 + klen
                ccnt = struct.unpack(">I", data[pos:pos + 4])[0]
                pos += 4
                for _c in range(ccnt):
                    tlen = struct.unpack(">H", data[pos:pos + 2])[0]
                    pos += 2 + tlen
                    clen = struct.unpack(">I", data[pos:pos + 4])[0]
                    pos += 4 + clen
            elif tag == 2:  # trusted cert entry
                tlen = struct.unpack(">H", data[pos:pos + 2])[0]
                pos += 2 + tlen
                clen = struct.unpack(">I", data[pos:pos + 4])[0]
                pos += 4 + clen
            else:
                break
        return {
            "format": "JKS",
            "version": version,
            "entry_count": count,
            "entries": [{"alias": a, "certificate_chain": []} for a in aliases] or [{"alias": "unknown", "certificate_chain": []}],
        }
    except Exception:
        return None


def _detect_build_and_modules(root: pathlib.Path, rel_files: List[str]) -> Tuple[Dict[str, Any], Dict[str, List[str]]]:
    """Detect JDK version, Spring Boot version, Gradle/Maven modules, and crypto libraries."""
    jdk_ver = "Unknown"
    sb_ver = "Unknown"
    build_tool = "Generic"
    modules: Dict[str, Dict[str, Any]] = {}
    lib_map: Dict[str, Dict[str, Any]] = {}

    gradle_files = [f for f in rel_files if f.endswith(("build.gradle", "build.gradle.kts", "dependencies.gradle", "settings.gradle", "settings.gradle.kts"))]
    maven_files = [f for f in rel_files if f.endswith("pom.xml")]

    if gradle_files:
        build_tool = "Gradle"
    elif maven_files:
        build_tool = "Maven"

    # Parse build files for JDK, Spring Boot, and dependencies
    for bf in (gradle_files + maven_files)[:160]:
        text = (root / bf).read_text(encoding="utf-8", errors="ignore")
        mod_dir = str(pathlib.Path(bf).parent).replace("\\", "/")
        mod_name = root.name if mod_dir in (".", "") else mod_dir.replace("/", ":")
        if bf.endswith(("build.gradle", "build.gradle.kts", "dependencies.gradle", "pom.xml")):
            modules.setdefault(mod_name, {"path": mod_dir, "deps": set()})

        if jdk_ver == "Unknown":
            m = re.search(r"JavaLanguageVersion\.of\(\s*(\d+)\s*\)|sourceCompatibility\s*=\s*['\"]?(?:1\.)?(\d+)|<java\.version>\s*(?:1\.)?(\d+)|<maven\.compiler\.release>\s*(\d+)", text)
            if m:
                jdk_ver = next(g for g in m.groups() if g)

        if sb_ver == "Unknown":
            m = re.search(r"org\.springframework\.boot['\"]\s+version\s+['\"]([^'\"]+)['\"]|spring-boot-starter-parent[\s\S]{0,180}?<version>([^<]+)</version>", text)
            if m:
                sb_ver = next(g for g in m.groups() if g).strip()

        # Project-to-project dependencies (Gradle: project(':x') or project(path: ':x'))
        for pm in re.finditer(r"project\s*\(\s*(?:path\s*:\s*)?['\"]:?([^'\"]+)['\"]", text):
            dep_mod = pm.group(1).lstrip(":")
            if dep_mod != mod_name and mod_name in modules:
                modules[mod_name]["deps"].add(dep_mod)

        # Project-to-project dependencies (Maven <dependency>...<artifactId>mod</artifactId>...</dependency>)
        if bf.endswith("pom.xml") and mod_name in modules:
            for dep_blk in re.findall(r"<dependency>([\s\S]*?)</dependency>", text):
                am = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", dep_blk)
                if am and am.group(1) != mod_name:
                    modules[mod_name]["raw_maven_deps"] = modules[mod_name].get("raw_maven_deps", set()) | {am.group(1)}

        # Crypto / transport libraries
        for line in text.splitlines():
            low = line.lower()
            for kw, role in CRYPTO_LIB_KEYWORDS:
                if kw in low:
                    is_test = any(t in low for t in ("testimplementation", "testcompile", "testruntime", "<scope>test"))
                    coord_m = re.search(r"['\"]([a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+(?::[a-zA-Z0-9_.-]+)?)['\"]", line)
                    coord = coord_m.group(1) if coord_m else kw
                    parts = coord.split(":")
                    ver = parts[2] if len(parts) >= 3 else "MANAGED_BY_BOM"
                    base_coord = ":".join(parts[:2])
                    rec = lib_map.setdefault(
                        base_coord,
                        {"coordinate": base_coord, "version": ver, "security_role": role, "used_in_production": not is_test, "modules": set()},
                    )
                    if not is_test:
                        rec["used_in_production"] = True
                    rec["modules"].add(mod_name)
                    break

    if not modules:
        modules[root.name] = {"path": ".", "deps": set()}

    # Resolve Maven internal module-to-module dependencies against discovered modules
    mod_names_set = set(modules.keys())
    for m_key, m_val in modules.items():
        for art in m_val.get("raw_maven_deps", set()):
            if art in mod_names_set and art != m_key:
                m_val["deps"].add(art)

    libs_list = [
        {
            "coordinate": r["coordinate"],
            "version": r["version"],
            "security_role": r["security_role"],
            "used_in_production": r["used_in_production"],
            "module_count": len(r["modules"]),
        }
        for r in sorted(lib_map.values(), key=lambda x: (not x["used_in_production"], x["coordinate"]))
    ]

    enabling_baseline = {
        "runtime_baseline": {
            "build_tool": build_tool,
            "jdk_toolchain_version": jdk_ver,
            "spring_boot_version": sb_ver,
        },
        "crypto_and_transport_libraries_count": len(libs_list),
        "crypto_and_transport_libraries": libs_list,
    }
    mod_deps = {k: sorted(v["deps"]) for k, v in modules.items()}
    return enabling_baseline, mod_deps


def scan_repository(
    repo_root: pathlib.Path,
    project_name: str,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> Dict[str, Any]:
    """Run full generic static scan on `repo_root` and return raw structured scan results."""
    if progress_cb:
        progress_cb(10, "枚举全仓文件并执行噪音剥离对账")

    rel_files: List[str] = []
    for p in repo_root.rglob("*"):
        if any(part in IGNORE_DIRS for part in p.parts):
            continue
        if p.is_file():
            rel_files.append(p.relative_to(repo_root).as_posix())
    rel_files.sort()

    noise_by_cat: Dict[str, int] = collections.Counter()
    prod_java_files: List[str] = []
    core_non_java_files: List[Tuple[str, str]] = []

    for rf in rel_files:
        is_noise, ncat = _is_test_or_noise(rf)
        if is_noise:
            noise_by_cat[ncat] += 1
            continue
        ext = pathlib.Path(rf).suffix.lower()
        name_low = pathlib.Path(rf).name.lower()
        if ext == ".java":
            prod_java_files.append(rf)
        elif ext in KEYSTORE_EXTS:
            core_non_java_files.append((rf, "CRYPTO_KEYSTORE"))
        elif name_low in ("build.gradle", "build.gradle.kts", "settings.gradle", "pom.xml"):
            core_non_java_files.append((rf, "GRADLE_BUILD_DEPS"))
        elif ext in CONFIG_EXTS or "dockerfile" in name_low or "nginx" in name_low:
            core_non_java_files.append((rf, "RUNTIME_ENV_CONFIG"))
        elif ext in (".xml", ".sql"):
            core_non_java_files.append((rf, "LIQUIBASE_OR_PERSISTENCE_XML" if ext == ".xml" else "DB_SQL_MIGRATION"))
        elif ext in (".kt", ".py", ".go", ".ts", ".js"):
            core_non_java_files.append((rf, "OTHER_PROD_SOURCE"))
        else:
            noise_by_cat["N4_OTHER_STATIC"] += 1

    if progress_cb:
        progress_cb(25, f"解析构建基线与模块依赖（共 {len(rel_files)} 文件，{len(prod_java_files)} 生产 Java）")

    enabling_baseline, mod_deps = _detect_build_and_modules(repo_root, rel_files)
    known_mod_paths = sorted(
        [(m, m.replace(":", "/")) for m in mod_deps.keys() if m != repo_root.name],
        key=lambda x: -len(x[1]),
    )

    def resolve_module(rf: str) -> str:
        for m, mp in known_mod_paths:
            if rf.startswith(mp + "/"):
                return m
        parts = rf.split("/")
        return parts[0] if len(parts) > 1 and parts[0] not in ("src", "config") else repo_root.name

    # Build L1/L2 hierarchy from modules + top-level packages
    assets_records: List[Dict[str, Any]] = []
    pkg_modules: Dict[str, Set[str]] = collections.defaultdict(set)

    for rf in prod_java_files:
        mod = resolve_module(rf)
        text_head = (repo_root / rf).read_text(encoding="utf-8", errors="ignore")[:1200]
        pm = re.search(r"^\s*package\s+([a-zA-Z0-9_.]+)\s*;", text_head, re.M)
        pkg = pm.group(1) if pm else "default"
        cls = pathlib.Path(rf).stem
        layer = _infer_arch_layer(pkg, cls)
        pkg_modules[pkg].add(mod)
        assets_records.append(
            {
                "file_path": rf,
                "module": mod,
                "package": pkg,
                "class_name": cls,
                "is_java": True,
                "layer": layer,
                "non_java_cat": None,
            }
        )

    for rf, cat in core_non_java_files:
        mod = resolve_module(rf)
        parent_dir = str(pathlib.Path(rf).parent).replace("\\", "/")
        assets_records.append(
            {
                "file_path": rf,
                "module": mod,
                "package": parent_dir if parent_dir != "." else "(root)",
                "class_name": pathlib.Path(rf).name,
                "is_java": False,
                "layer": "NON_JAVA",
                "non_java_cat": cat,
            }
        )

    # Group into L1 domains (by module if multi-module, else by top package segment)
    distinct_mods = sorted({a["module"] for a in assets_records})
    use_mod_as_l1 = len(distinct_mods) >= 2

    def infer_l1_key(a: Dict[str, Any]) -> str:
        if use_mod_as_l1:
            return a["module"]
        if a["is_java"] and a["package"] != "default":
            segs = a["package"].split(".")
            return ".".join(segs[:4]) if len(segs) >= 4 else a["package"]
        return a["non_java_cat"] or "config"

    l1_keys_counts = collections.Counter(infer_l1_key(a) for a in assets_records)
    # Keep top 12 L1 groups, fold tail into "其他支撑模块"
    top_l1_keys = [k for k, _ in l1_keys_counts.most_common(12)]
    l1_key_to_id: Dict[str, str] = {}
    l1_id_to_name: Dict[str, str] = {}
    for idx, k in enumerate(top_l1_keys, start=1):
        lid = f"D{idx:02d}"
        l1_key_to_id[k] = lid
        l1_id_to_name[lid] = k
    if len(l1_keys_counts) > 12:
        other_id = f"D{len(top_l1_keys) + 1:02d}"
        l1_id_to_name[other_id] = "其他支撑模块"
    else:
        other_id = None

    for a in assets_records:
        k = infer_l1_key(a)
        lid = l1_key_to_id.get(k, other_id or "D01")
        a["l1_id"] = lid
        if a["is_java"] and a["package"] != "default":
            segs = a["package"].split(".")
            sub_k = segs[min(4, len(segs) - 1)] if len(segs) > 3 else segs[-1]
        else:
            sub_k = a["non_java_cat"] or "resources"
        a["l2_key"] = sub_k

    # Assign deterministic L2 IDs per L1
    l2_map: Dict[Tuple[str, str], str] = {}
    l2_names: Dict[str, str] = {}
    for lid in sorted(l1_id_to_name.keys()):
        sub_keys = sorted({a["l2_key"] for a in assets_records if a["l1_id"] == lid})
        for sidx, sk in enumerate(sub_keys, start=1):
            l2_id = f"{lid}-{sidx:02d}"
            l2_map[(lid, sk)] = l2_id
            l2_names[l2_id] = sk
    for a in assets_records:
        a["l2_id"] = l2_map[(a["l1_id"], a["l2_key"])]

    asset_by_path = {a["file_path"]: a for a in assets_records}

    if progress_cb:
        progress_cb(45, "执行密码资产发现、密钥库只读审计与敏捷性反模式扫描")

    inventory: List[Dict[str, Any]] = []
    antipatterns: List[Dict[str, Any]] = []
    keystore_summary: Dict[str, Any] = {}
    inv_seq = 0
    ap_seq = 0

    for a in assets_records:
        fp = a["file_path"]
        full_p = repo_root / fp
        ext = full_p.suffix.lower()

        if a["non_java_cat"] == "CRYPTO_KEYSTORE":
            inv_seq += 1
            jks_meta = _parse_jks_readonly(full_p) if ext in (".jks", ".keystore", ".truststore") else None
            if jks_meta:
                keystore_summary[fp] = jks_meta
            inventory.append(
                {
                    "finding_id": f"FIN-JKS-{inv_seq:04d}",
                    "rule_id": "FIN-KEYSTORE-ARTIFACT",
                    "source_type": "KEYSTORE_JKS",
                    "algorithm_family": "RSA/X.509",
                    "algorithm_name": f"{ext.lstrip('.').upper()} Keystore/Cert",
                    "oid": "1.2.840.113549.1.1.1",
                    "is_quantum_vulnerable": "True",
                    "pqc_role": "KEY_ESTABLISHMENT_AND_SIG",
                    "attribution_layer": "INFRA_TRANSPORT",
                    "l1_id": a["l1_id"],
                    "l2_id": a["l2_id"],
                    "file_path": fp,
                    "line_number": "1",
                    "code_snippet": f"Embedded keystore/certificate artifact ({full_p.stat().st_size} bytes)",
                }
            )
            ap_seq += 1
            antipatterns.append(
                {
                    "finding_id": f"AP-{ap_seq:04d}",
                    "severity": "HIGH",
                    "antipattern_code": "EMBEDDED_KEYSTORE_ARTIFACT",
                    "file_path": fp,
                    "line_number": "1",
                    "detail": "仓库内嵌密钥库或证书文件，存在私钥泄露、证书过期及 PQC 证书轮换僵化风险",
                    "evidence": fp,
                }
            )
            continue

        # Read text file safely (skip files > 2MB)
        try:
            if full_p.stat().st_size > 2 * 1024 * 1024:
                continue
            lines = full_p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            continue

        if a["is_java"]:
            for ln, line in enumerate(lines, start=1):
                s = line.strip()
                if not s or s.startswith(("//", "*", "/*")):
                    continue
                for rule_id, pat, fam, aname, oid, is_qv, role, attr in JAVA_CRYPTO_RULES:
                    m = pat.search(s)
                    if m:
                        inv_seq += 1
                        alg_detail = next((g for g in m.groups() if g), aname) if m.lastindex else aname
                        qv_flag = is_qv
                        if rule_id == "JCA-TLS-CTX" and alg_detail.upper() in ("TLSV1.3",):
                            qv_flag = True  # Still key-exchange vulnerable without hybrid KEM
                        inventory.append(
                            {
                                "finding_id": f"FIN-JAVA-{inv_seq:04d}",
                                "rule_id": rule_id,
                                "source_type": "JAVA_SOURCE",
                                "algorithm_family": fam,
                                "algorithm_name": alg_detail[:48],
                                "oid": oid,
                                "is_quantum_vulnerable": "True" if qv_flag else "False",
                                "pqc_role": role,
                                "attribution_layer": attr,
                                "l1_id": a["l1_id"],
                                "l2_id": a["l2_id"],
                                "file_path": fp,
                                "line_number": str(ln),
                                "code_snippet": s[:180],
                            }
                        )
                        # Check hardcoded algorithm / weak algorithm anti-patterns
                        if rule_id in ("JCA-CIPHER-SYM", "JCA-CIPHER-ASYM", "JCA-SIG", "JCA-KDF", "JCA-DIGEST"):
                            alg_up = alg_detail.upper()
                            if any(w in alg_up for w in ("MD5", "SHA1", "SHA-1", "DES", "RC4", "ECB")):
                                ap_seq += 1
                                antipatterns.append(
                                    {
                                        "finding_id": f"AP-{ap_seq:04d}",
                                        "severity": "HIGH",
                                        "antipattern_code": "WEAK_CLASSIC_ALGORITHM",
                                        "file_path": fp,
                                        "line_number": str(ln),
                                        "detail": f"使用了已淘汰或弱经典算法/模式 ({alg_detail})，须先完成密码卫生加固",
                                        "evidence": s[:160],
                                    }
                                )
                            elif rule_id == "JCA-CIPHER-SYM" and "CBC" in alg_up:
                                ap_seq += 1
                                antipatterns.append(
                                    {
                                        "finding_id": f"AP-{ap_seq:04d}",
                                        "severity": "MEDIUM",
                                        "antipattern_code": "HARDCODED_CRYPTO_ALGORITHM",
                                        "file_path": fp,
                                        "line_number": str(ln),
                                        "detail": f"硬编码对称加密算法与 CBC 模式 ({alg_detail})，建议外置配置并升级至 AES-256-GCM",
                                        "evidence": s[:160],
                                    }
                                )
                        break

                # TLS validation bypass anti-pattern
                if re.search(r"TrustAll|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|checkServerTrusted\s*\([^)]*\)\s*\{\s*\}|verify\s*\([^)]*\)\s*\{\s*return\s+true", s):
                    ap_seq += 1
                    antipatterns.append(
                        {
                            "finding_id": f"AP-{ap_seq:04d}",
                            "severity": "CRITICAL",
                            "antipattern_code": "TLS_CERT_VALIDATION_BYPASS",
                            "file_path": fp,
                            "line_number": str(ln),
                            "detail": "存在绕过 TLS 证书链或主机名校验的高危实现，不修复将使 PQC 身份认证彻底失效",
                            "evidence": s[:160],
                        }
                    )
        else:
            # Non-Java configs & Liquibase/SQL column-width constraints
            for ln, line in enumerate(lines, start=1):
                s = line.strip()
                if not s or s.startswith(("#", "--")):
                    continue
                if a["non_java_cat"] in ("RUNTIME_ENV_CONFIG", "OTHER_PROD_SOURCE"):
                    for rule_id, pat, fam, aname, oid, is_qv, role in CONFIG_CRYPTO_RULES:
                        if pat.search(s):
                            inv_seq += 1
                            inventory.append(
                                {
                                    "finding_id": f"FIN-CFG-{inv_seq:04d}",
                                    "rule_id": rule_id,
                                    "source_type": "RUNTIME_CONFIG",
                                    "algorithm_family": fam,
                                    "algorithm_name": aname,
                                    "oid": oid,
                                    "is_quantum_vulnerable": "True" if is_qv else "False",
                                    "pqc_role": role,
                                    "attribution_layer": "INFRA_TRANSPORT",
                                    "l1_id": a["l1_id"],
                                    "l2_id": a["l2_id"],
                                    "file_path": fp,
                                    "line_number": str(ln),
                                    "code_snippet": s[:180],
                                }
                            )
                            break
                    if re.search(r"proxy_ssl_verify\s+off|insecureSkipVerify\s*:\s*true|verify_ssl\s*[:=]\s*false", s, re.I):
                        ap_seq += 1
                        antipatterns.append(
                            {
                                "finding_id": f"AP-{ap_seq:04d}",
                                "severity": "CRITICAL",
                                "antipattern_code": "TLS_CERT_VALIDATION_BYPASS",
                                "file_path": fp,
                                "line_number": str(ln),
                                "detail": "运行/网关配置显式关闭了 TLS 证书校验，存在中间人攻击与 PQC 认证失效隐患",
                                "evidence": s[:160],
                            }
                        )
                elif a["non_java_cat"] in ("LIQUIBASE_OR_PERSISTENCE_XML", "DB_SQL_MIGRATION"):
                    cm = re.search(r"(?:name|column)\s*=\s*['\"]?([a-zA-Z0-9_]*(?:token|cert|pubkey|public_key|signature|jwk|secret|key_val)[a-zA-Z0-9_]*)['\"]?.*?(?:VARCHAR|VARCHAR2)\s*\(\s*(\d+)\s*\)", s, re.I)
                    if cm and int(cm.group(2)) < 4096:
                        ap_seq += 1
                        antipatterns.append(
                            {
                                "finding_id": f"AP-{ap_seq:04d}",
                                "severity": "HIGH",
                                "antipattern_code": "PQC_DB_COLUMN_WIDTH_RISK",
                                "file_path": fp,
                                "line_number": str(ln),
                                "detail": f"字段 {cm.group(1)} 定义为 VARCHAR({cm.group(2)}) < 4096，迁移至 ML-DSA/PQC 令牌或证书时可能触发截断",
                                "evidence": s[:160],
                            }
                        )

    return {
        "project_name": project_name,
        "total_repo_files": len(rel_files),
        "prod_java_count": len(prod_java_files),
        "core_non_java_count": len(core_non_java_files),
        "noise_total": sum(noise_by_cat.values()),
        "noise_by_category": {
            "N1_TEST_AND_BDD": {"count": noise_by_cat.get("N1_TEST_AND_BDD", 0)},
            "N2_DOCS_AND_DIAGRAMS": {"count": noise_by_cat.get("N2_DOCS_AND_DIAGRAMS", 0)},
            "N3_CICD_RELEASE_AND_TOOLING": {"count": noise_by_cat.get("N3_CICD_RELEASE_AND_TOOLING", 0)},
            "N4_LEGACY_DB_DUMPS": {"count": noise_by_cat.get("N4_OTHER_STATIC", 0)},
        },
        "core_non_java_by_category": dict(collections.Counter(c for _, c in core_non_java_files)),
        "assets_records": assets_records,
        "asset_by_path": asset_by_path,
        "pkg_modules": pkg_modules,
        "l1_id_to_name": l1_id_to_name,
        "l2_names": l2_names,
        "enabling_baseline": enabling_baseline,
        "mod_deps": mod_deps,
        "inventory": inventory,
        "antipatterns": antipatterns,
        "keystore_summary": keystore_summary,
    }
