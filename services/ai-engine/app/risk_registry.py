"""
Stage 2 evidence-weighting metadata: a static permission/API -> risk-weight
registry, seeded from CICAndMal2020 feature-importance categories and
augmented with entries for Android 12-15 surfaces the 2020 dataset predates.

This registry NEVER gates detection on its own — it only calibrates how much
extra weight a Stage 3 finding gets if the underlying permission/API
combination is known-high-risk. A finding outside this registry still counts
at base weight (see stage3_ai_analysis.py: registry_multiplier defaults to 1.0
for anything not listed here).
"""

from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class RiskCategory:
    category: str
    permissions_or_apis: List[str]
    weight_multiplier: float
    rationale: str
    source: str  # "CICAndMal2020" or "2024-25 augmentation"


# CICAndMal2020-derived categories (permissions/APIs whose presence
# correlates most strongly with the malware class in that dataset's
# feature-importance analysis).
_CICANDMAL2020_CATEGORIES: List[RiskCategory] = [
    RiskCategory(
        category="sms_interception",
        permissions_or_apis=[
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "SmsManager.sendTextMessage",
        ],
        weight_multiplier=1.3,
        rationale="Strong correlator with OTP-interception banking trojans in CICAndMal2020.",
        source="CICAndMal2020",
    ),
    RiskCategory(
        category="accessibility_abuse",
        permissions_or_apis=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "AccessibilityService.onAccessibilityEvent",
        ],
        weight_multiplier=1.3,
        rationale="Core mechanism for overlay/screen-scraping banking trojans.",
        source="CICAndMal2020",
    ),
    RiskCategory(
        category="overlay_injection",
        permissions_or_apis=[
            "android.permission.SYSTEM_ALERT_WINDOW",
            "WindowManager.addView",
        ],
        weight_multiplier=1.3,
        rationale="Classic overlay-attack surface for credential harvesting.",
        source="CICAndMal2020",
    ),
    RiskCategory(
        category="contacts_data_exfil",
        permissions_or_apis=[
            "android.permission.READ_CONTACTS",
            "ContactsContract.Contacts",
        ],
        weight_multiplier=1.15,
        rationale="Common secondary payload (contact harvesting) in banking-trojan families.",
        source="CICAndMal2020",
    ),
    RiskCategory(
        category="dynamic_code_loading",
        permissions_or_apis=[
            "dalvik.system.DexClassLoader",
            "java.lang.reflect",
        ],
        weight_multiplier=1.2,
        rationale="Used to stage second-stage payloads or evade static scanning.",
        source="CICAndMal2020",
    ),
    RiskCategory(
        category="network_exfil",
        permissions_or_apis=[
            "android.permission.INTERNET",
            "java.net.HttpURLConnection",
            "okhttp3.OkHttpClient",
        ],
        weight_multiplier=1.1,
        rationale="Necessary but not sufficient on its own — weighted low, combined with other categories it compounds.",
        source="CICAndMal2020",
    ),
]

# Manual augmentation: permissions/APIs observed in 2024-2025 banking-trojan
# samples (GodFather, DogeRAT, FakeCalls families) that CICAndMal2020 (a
# 2020-era dataset) does not cover. Per the source spec, these are added at
# base evidence weight rather than left unweighted, so the registry doesn't
# systematically underweight newer Android attack surfaces.
_AUGMENTED_CATEGORIES: List[RiskCategory] = [
    RiskCategory(
        category="notification_listener_abuse",
        permissions_or_apis=[
            "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
            "NotificationListenerService.onNotificationPosted",
        ],
        weight_multiplier=1.25,
        rationale="Used to intercept banking-app push notifications as an OTP-interception alternative post Android-13 SMS restrictions.",
        source="2024-25 augmentation",
    ),
    RiskCategory(
        category="accessibility_lockdown_bypass",
        permissions_or_apis=[
            "AccessibilityServiceInfo.FLAG_REQUEST_ACCESSIBILITY_BUTTON",
            "canRequestFilterKeyEvents",
        ],
        weight_multiplier=1.2,
        rationale="Techniques observed circumventing Android 13+ restricted-settings accessibility lockdown.",
        source="2024-25 augmentation",
    ),
    RiskCategory(
        category="overlay_api_13plus",
        permissions_or_apis=[
            "TYPE_APPLICATION_OVERLAY",
            "android.permission.SCHEDULE_EXACT_ALARM",
        ],
        weight_multiplier=1.15,
        rationale="Overlay-construction pattern adapted for Android 13+ overlay API changes.",
        source="2024-25 augmentation",
    ),
    RiskCategory(
        category="upi_transaction_manipulation",
        permissions_or_apis=[
            "android.permission.QUERY_ALL_PACKAGES",
            "UsageStatsManager.queryUsageStats",
        ],
        weight_multiplier=1.2,
        rationale="Used to detect foreground UPI/banking apps as a trigger for overlay or interception logic.",
        source="2024-25 augmentation",
    ),
]

ALL_CATEGORIES: List[RiskCategory] = _CICANDMAL2020_CATEGORIES + _AUGMENTED_CATEGORIES

# Fast lookup: permission/API string -> best (max) multiplier across all
# categories it appears in.
_LOOKUP: Dict[str, float] = {}
for _cat in ALL_CATEGORIES:
    for _item in _cat.permissions_or_apis:
        _LOOKUP[_item] = max(_LOOKUP.get(_item, 1.0), _cat.weight_multiplier)


def registry_multiplier_for(permissions_or_apis_touched: List[str]) -> float:
    """
    Given the permissions/APIs a class touches, return the highest applicable
    risk-registry multiplier. Returns 1.0 (base weight, no penalty) if none
    match — per the source spec, novel findings outside the registry still
    count, just without the confidence boost.
    """
    if not permissions_or_apis_touched:
        return 1.0
    matches = [_LOOKUP[p] for p in permissions_or_apis_touched if p in _LOOKUP]
    return max(matches) if matches else 1.0


def registry_category_for(permissions_or_apis_touched: List[str]) -> str | None:
    """Return the matched category name, for evidence-weighting metadata/audit trail."""
    best_cat, best_weight = None, 1.0
    for cat in ALL_CATEGORIES:
        if any(p in cat.permissions_or_apis for p in permissions_or_apis_touched):
            if cat.weight_multiplier > best_weight:
                best_cat, best_weight = cat.category, cat.weight_multiplier
    return best_cat


if __name__ == "__main__":
    # quick sanity check
    test = ["android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.INTERNET"]
    print("multiplier:", registry_multiplier_for(test))
    print("category:", registry_category_for(test))
    print(f"Total registry entries: {len(ALL_CATEGORIES)} categories, {len(_LOOKUP)} indexed permissions/APIs")
