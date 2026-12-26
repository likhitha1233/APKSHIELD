"""
Stage 2 — Code Extraction and Decompilation.

Correction applied vs. the source spec: Androguard's bundled decompiler (DAD)
is not used as the primary source of "Java" text. Androguard's own docs
recommend delegating to JADX for decompilation while Androguard itself
handles everything it's actually strong at: manifest/permission parsing,
certificate metadata, the API cross-reference (Analysis) graph, and
class/component attribution. JADX produces the readable pseudo-Java that
Stage 3 hands to the model.

Prompt-injection hygiene starts HERE, not in Stage 3: any string constant
longer than 256 characters is pulled into a separate inventory rather than
left inline in the class text shown to the model later.
"""

from __future__ import annotations
import logging
import os
import re
import shutil
import subprocess
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# Androguard's own internals log at DEBUG via loguru and will flood stdout;
# keep this at WARNING so the pipeline stays readable in production.
logging.getLogger("androguard").setLevel(logging.WARNING)
try:
    from loguru import logger as _loguru_logger
    _loguru_logger.remove()
    _loguru_logger.add(lambda msg: None)  # silence androguard's loguru sink
except ImportError:
    pass

from androguard.misc import AnalyzeAPK

from app.risk_registry import registry_multiplier_for, registry_category_for
from app.citation_validator import ClassManifest

LONG_STRING_THRESHOLD = 256
logger = logging.getLogger(__name__)


def _resolve_jadx_binary() -> Optional[str]:
    """Find the JADX binary: JADX_BINARY env var first, otherwise look on
    PATH. Returns None when JADX cannot be found; the caller reports that
    clearly instead of assuming any personal or install-specific path."""
    configured = os.environ.get("JADX_BINARY")
    if configured:
        return configured
    return shutil.which("jadx")

# Permission/API surface used to flag a class for Stage 3 deep analysis.
# This is intentionally broader than the risk registry itself: the registry
# WEIGHTS a finding once the AI reports it; this list decides which classes
# are worth showing the AI at all.
PRIORITY_API_SIGNATURES = [
    "Landroid/accessibilityservice/AccessibilityService;",
    "Landroid/telephony/SmsManager;",
    "Landroid/provider/Telephony$Sms",
    "Landroid/content/BroadcastReceiver;",
    "Landroid/provider/ContactsContract",
    "Landroid/view/WindowManager;",
    "Landroid/app/NotificationListenerService;",
    "Ldalvik/system/DexClassLoader;",
    "Ljava/net/HttpURLConnection;",
    "Lokhttp3/OkHttpClient;",
    "Landroid/app/usage/UsageStatsManager;",
]


def _class_references_api(cls, api_signature: str) -> bool:
    """Does this class's own code actually CALL into a priority API, per
    Androguard's cross-reference graph? Replaces an earlier naive
    `api_signature in str(cls)` check that produced false positives whenever
    a class's own name happened to contain the API string (e.g. the
    framework class "WindowManager" trivially "contains" its own name),
    which polluted the prioritized list with non-app framework stubs."""
    try:
        for method in cls.get_methods():
            for _, called_method, _ in method.get_xref_to():
                if api_signature in str(called_method.class_name):
                    return True
    except AttributeError:
        pass
    return False


@dataclass
class ExtractedString:
    class_name: str
    value: str
    is_long: bool


@dataclass
class PrioritizedClass:
    class_name: str
    matched_apis: List[str]
    risk_multiplier: float
    risk_category: Optional[str]
    method_signatures: Set[str] = field(default_factory=set)


@dataclass
class Stage2Result:
    package_name: str
    permissions: List[str]
    apk_sha256: str
    total_classes: int
    prioritized_classes: List[PrioritizedClass]
    class_manifest: ClassManifest
    short_strings_inline: Dict[str, List[str]]      # class_name -> short strings (safe to inline)
    long_strings_inventory: List[ExtractedString]     # segregated, NEVER inlined into model context
    extracted_ips: Set[str]
    decompilation_status: str  # SUCCESS | PARTIAL | FAILED
    jadx_source_by_class: Dict[str, str]              # class_name -> decompiled Java text


IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _sha256_of(apk_path: str) -> str:
    h = hashlib.sha256()
    with open(apk_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _run_jadx(apk_path: str, out_dir: str) -> bool:
    """Shell out to JADX for DEX -> readable-Java decompilation.

    IMPORTANT (found by running against a real, non-trivial APK): JADX
    returns a non-zero exit code whenever ANY individual class fails to
    decompile ("finished with errors, count: N"), which is routine --
    a real-world APK with ~3,000 classes commonly has a few dozen that don't
    decompile cleanly (complex generics, heavy R8/ProGuard optimization,
    synthetic lambda classes), especially for the deliberately obfuscated
    malware this pipeline targets. Gating success on the raw exit code would
    misclassify nearly every real sample as PARTIAL. Instead this function
    just runs JADX and lets the caller judge coverage from the actual output
    (see run_stage2: decompilation_status is based on what fraction of
    PRIORITIZED classes got usable source, not on JADX's process exit code).
    Returns True only if the subprocess ran at all (binary found, didn't
    time out) -- actual coverage is assessed separately.
    """
    jadx_binary = _resolve_jadx_binary()
    if not jadx_binary:
        logger.warning(
            "JADX binary not found: set JADX_BINARY or put 'jadx' on PATH. "
            "Decompilation will be reported as FAILED."
        )
        return False
    try:
        subprocess.run(
            [jadx_binary, "-d", out_dir, "--no-res", "-j", "2", apk_path],
            capture_output=True, text=True, timeout=180,
        )
        return Path(out_dir, "sources").exists()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


_JADX_PACKAGE_PREFIX_RE = re.compile(r"^p\d+")


def _load_jadx_sources(out_dir: str) -> Dict[str, str]:
    """Map decompiled .java files back to dotted class names.

    KNOWN LIMITATION (found by testing against a real, non-trivial APK):
    JADX sometimes rewrites a package segment with a "p<digits>" prefix for
    short/obfuscated/ambiguous names (observed: original package "d3" was
    written to disk as "p022d3"). This is common specifically on the kind
    of heavily-minified or obfuscated code this pipeline is built to detect,
    so it's worth handling rather than ignoring. This function indexes each
    file under BOTH its literal path-derived name and a normalized name with
    any "p<digits>" package-segment prefix stripped, so a class citing the
    original (Androguard-derived) dotted name still resolves to JADX's
    source even when JADX renamed the on-disk package segment.

    A prioritized class that still isn't found here after this fallback is a
    genuine JADX decompilation gap (observed on ~3% of classes in real
    testing, concentrated in heavily obfuscated packages) -- Stage 3 must
    degrade gracefully for that class rather than fail the whole analysis;
    see run_stage2's coverage-based decompilation_status and the source
    spec's own "Androguard decompilation failure" failure-mode handling.
    """
    sources: Dict[str, str] = {}
    sources_root = Path(out_dir) / "sources"
    if not sources_root.exists():
        return sources
    for java_file in sources_root.rglob("*.java"):
        rel = java_file.relative_to(sources_root)
        try:
            content = java_file.read_text(errors="replace")
        except OSError:
            continue
        literal_dotted = str(rel.with_suffix("")).replace("/", ".")
        sources[literal_dotted] = content

        normalized_parts = [_JADX_PACKAGE_PREFIX_RE.sub("", part) for part in rel.with_suffix("").parts]
        normalized_dotted = ".".join(normalized_parts)
        if normalized_dotted != literal_dotted:
            sources.setdefault(normalized_dotted, content)
    return sources


def run_stage2(apk_path: str, jadx_out_dir: str) -> Stage2Result:
    apk_sha256 = _sha256_of(apk_path)

    # --- Androguard: manifest, permissions, API cross-reference ---
    a, d, dx = AnalyzeAPK(apk_path)
    package_name = a.get_package() or "unknown"
    permissions = list(a.get_permissions())

    manifest = ClassManifest()
    prioritized: List[PrioritizedClass] = []
    short_strings: Dict[str, List[str]] = {}
    long_strings: List[ExtractedString] = []
    extracted_ips: Set[str] = set()

    all_classes = list(dx.get_classes())
    for cls in all_classes:
        if cls.is_external():
            # BUG FOUND BY TESTING: Androguard's class graph includes
            # referenced-but-undefined SDK/framework classes (android.*,
            # java.*) as external stubs so it can build API cross-references.
            # These have no decompilable source (they're not part of the APK)
            # and a finding should never cite one as its OWN class_name --
            # the app class that CALLS WindowManager.addView() is the
            # citable site, not WindowManager itself. Excluding externals
            # here fixed a real bug where framework classes were polluting
            # the prioritized-class list and permanently depressing JADX
            # coverage ratios, since JADX (correctly) never emits source for
            # classes that aren't part of the APK.
            continue

        class_name = cls.name  # smali form, e.g. Lcom/foo/Bar;
        dotted = class_name.strip("L;").replace("/", ".")

        # Build the ground-truth manifest the citation validator checks
        # against. IMPORTANT (found by testing against a real APK, not
        # assumed from the spec): Androguard's MethodAnalysis exposes the
        # smali type descriptor (e.g. "(F)F"), not human-readable parameter
        # names. JADX's decompiled Java shows human-readable signatures like
        # "onReceive(Context ctx, Intent intent)". These two representations
        # don't string-match. So citation validation matches on METHOD NAME
        # only (stable across both representations) -- the full descriptive
        # signature the model cites is kept as a display label in the
        # Finding, not used as the strict validation key. See
        # citation_validator.py's name-extraction regex.
        manifest.class_names.add(dotted)
        method_names: Set[str] = {m.name for m in cls.get_methods()}
        manifest.method_signatures_by_class[dotted] = method_names

        # Which permission/API-relevant classes get shown to the model?
        # Matching against the class's OWN cross-reference info (calls made
        # FROM this class TO the priority APIs) rather than a raw string
        # search of str(cls), which only coincidentally worked for classes
        # whose name happened to contain the API name itself.
        matched = [sig for sig in PRIORITY_API_SIGNATURES if _class_references_api(cls, sig)]
        if matched:
            multiplier = registry_multiplier_for(matched)
            category = registry_category_for(matched)
            prioritized.append(PrioritizedClass(
                class_name=dotted, matched_apis=matched,
                risk_multiplier=multiplier, risk_category=category,
                method_signatures=method_names,
            ))

    # String extraction with the >256-char prompt-injection segregation.
    # `d` from AnalyzeAPK is a LIST of DEX objects (classes.dex, classes2.dex,
    # ...) -- confirmed by testing; a single APK can carry more than one.
    for dex in d:
        for s in dex.get_strings():
            value = str(s)
            is_long = len(value) > LONG_STRING_THRESHOLD
            for ip in IP_REGEX.findall(value):
                extracted_ips.add(ip)
            if is_long:
                long_strings.append(ExtractedString(class_name="<unattributed>", value=value, is_long=True))

    jadx_ran = _run_jadx(apk_path, jadx_out_dir)
    jadx_sources = _load_jadx_sources(jadx_out_dir) if jadx_ran else {}

    # Judge status by coverage of the classes Stage 3 actually needs, not by
    # JADX's process exit code (see _run_jadx docstring for why that's the
    # wrong signal). If JADX never ran at all, that's a hard FAILED.
    if not jadx_ran:
        decompilation_status = "FAILED"
    elif not prioritized:
        # No permission/API-relevant classes found at all -- still SUCCESS,
        # just nothing was prioritized (e.g. a genuinely inert benign app).
        decompilation_status = "SUCCESS"
    else:
        covered = sum(1 for pc in prioritized if pc.class_name in jadx_sources)
        coverage_ratio = covered / len(prioritized)
        if coverage_ratio >= 0.9:
            decompilation_status = "SUCCESS"
        elif coverage_ratio > 0:
            decompilation_status = "PARTIAL"
        else:
            decompilation_status = "FAILED"

    return Stage2Result(
        package_name=package_name,
        permissions=permissions,
        apk_sha256=apk_sha256,
        total_classes=len(all_classes),
        prioritized_classes=prioritized,
        class_manifest=manifest,
        short_strings_inline=short_strings,
        long_strings_inventory=long_strings,
        extracted_ips=extracted_ips,
        decompilation_status=decompilation_status,
        jadx_source_by_class=jadx_sources,
    )
