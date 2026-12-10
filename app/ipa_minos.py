#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ipa_minos.py —— 检测 iPA 的声明/二进制最低系统版本与已知强链接依赖，并识别被自签工具“解除版本限制”的安装包。

用法:
    python ipa_minos.py 某个.ipa [更多.ipa 或文件夹 ...] [--json] [--no-hash] [--target 16.5] [--no-color] [--dialog]

纯 Python 3 标准库实现（zipfile / plistlib / hashlib / struct / ctypes），不需要 Xcode、otool 或任何第三方库，
Windows / macOS / Linux 都能用。Windows 上可直接拖入 iPA / 文件夹，或双击弹出文件选择框。
"""
import sys, os, re, json, struct, zipfile, plistlib, hashlib, unicodedata, datetime

TOOL_VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# 版本可用性表（依据 Apple SDK 头文件 / .swiftinterface 中的 @available / API_AVAILABLE 标注整理）
# 宁缺毋滥：只收录确定引入版本的公开框架与符号，避免误报偏高。
# ---------------------------------------------------------------------------
# 系统框架 /System/Library/Frameworks/<名>.framework 首次出现的系统版本
FRAMEWORK_INTRO = {
    # 系统 11
    "ARKit": "11.0", "CoreML": "11.0", "Vision": "11.0", "DeviceCheck": "11.0", "CoreNFC": "11.0",
    "IdentityLookup": "11.0", "PDFKit": "11.0", "FileProviderUI": "11.0", "ClassKit": "11.4",
    # 系统 12
    "AuthenticationServices": "12.0", "Network": "12.0", "NaturalLanguage": "12.0", "CarPlay": "12.0",
    "IdentityLookupUI": "12.0",
    # 系统 13
    "SwiftUI": "13.0", "Combine": "13.0", "CryptoKit": "13.0", "RealityKit": "13.0", "BackgroundTasks": "13.0",
    "LinkPresentation": "13.0", "PencilKit": "13.0", "QuickLookThumbnailing": "13.0", "VisionKit": "13.0",
    "CoreHaptics": "13.0", "MetricKit": "13.0", "SoundAnalysis": "13.0", "ExposureNotification": "13.5",
    # 系统 14
    "AppTrackingTransparency": "14.0", "WidgetKit": "14.0", "AppClip": "14.0", "UniformTypeIdentifiers": "14.0",
    "NearbyInteraction": "14.0", "MLCompute": "14.0", "Accessibility": "14.0", "MediaSetup": "14.0",
    "ScreenTime": "14.0", "AdServices": "14.3",
    # 系统 15
    "GroupActivities": "15.0", "ShazamKit": "15.0", "FamilyControls": "15.0", "ManagedSettings": "15.0",
    "DeviceActivity": "15.0", "CoreLocationUI": "15.0", "MusicKit": "15.0", "OSLog": "15.0",
    "DataDetection": "15.0", "ThreadNetwork": "15.0", "ProximityReader": "15.4",
    # 系统 16
    "RoomPlan": "16.0", "Charts": "16.0", "AppIntents": "16.0", "WeatherKit": "16.0", "SharedWithYou": "16.0",
    "CoreTransferable": "16.0", "ManagedSettingsUI": "16.0", "_PhotosUI_SwiftUI": "16.0",
    "BackgroundAssets": "16.0", "DeviceDiscoveryExtension": "16.0", "ExtensionKit": "16.0",
    "PushToTalk": "16.0", "SafetyKit": "16.0", "CreateMLComponents": "16.0", "Spatial": "16.0",
    "ActivityKit": "16.1", "Matter": "16.1", "MatterSupport": "16.1",
    # 系统 17
    "SwiftData": "17.0", "TipKit": "17.0", "Observation": "17.0", "Symbols": "17.0",
    "SensitiveContentAnalysis": "17.0", "Cinematic": "17.0", "DeveloperToolsSupport": "17.0",
    "WorkoutKit": "17.0", "DockKit": "17.0",
    "JournalingSuggestions": "17.2", "Translation": "17.4", "FinanceKit": "17.4",
    "BrowserEngineKit": "17.4", "BrowserEngineCore": "17.4", "AdAttributionKit": "17.4",
    "MarketplaceKit": "17.4", "LiveCommunicationKit": "17.4",
    # 系统 18
    "SwiftUICore": "18.0", "LockedCameraCapture": "18.0", "AccessorySetupKit": "18.0",
    "ImagePlayground": "18.1",
    # 系统 26
    "FoundationModels": "26.0", "AlarmKit": "26.0", "PaperKit": "26.0",
    "WiFiAware": "26.0", "VisualIntelligence": "26.0", "GameSave": "26.0",
}

# /usr/lib/swift/ 下的 Swift 运行库。该目录从 12.2 起才存在（ABI 稳定），未列出的一律按 12.2。
SWIFT_LIB_INTRO = {
    "libswift_Concurrency.dylib": "15.0",
    "libswift_StringProcessing.dylib": "16.0",
    "libswift_RegexParser.dylib": "16.0",
    "libswiftDistributed.dylib": "16.0",
    "libswiftObservation.dylib": "17.0",
    "libswiftSynchronization.dylib": "18.0",
    "libswift_Builtin_float.dylib": "18.0",
    "libswift_Volatile.dylib": "18.0",
}
SWIFT_LIB_DEFAULT = "12.2"

# 导入符号表：(匹配方式, 模式, 版本[, 显示名])
#   'swift'  : 对 Swift 混淆名做子串匹配，模式由 (模块, 名称, 后缀) 生成，要求前一个字符不是数字
#   'viewmod': SwiftUI View 扩展方法  7SwiftUI4ViewPAAE<len><name>
#   'objc'   : Objective-C 类  _OBJC_CLASS_$_<名>
SYMBOL_RULES_SRC = [
    # ---- SwiftUI 14 ----
    ("swift", ("SwiftUI", "App", "P"), "14.0"), ("swift", ("SwiftUI", "WindowGroup", "V"), "14.0"),
    ("swift", ("SwiftUI", "StateObject", "V"), "14.0"), ("swift", ("SwiftUI", "AppStorage", "V"), "14.0"),
    ("swift", ("SwiftUI", "SceneStorage", "V"), "14.0"), ("swift", ("SwiftUI", "LazyVGrid", "V"), "14.0"),
    ("swift", ("SwiftUI", "LazyHGrid", "V"), "14.0"), ("swift", ("SwiftUI", "LazyVStack", "V"), "14.0"),
    ("swift", ("SwiftUI", "LazyHStack", "V"), "14.0"), ("swift", ("SwiftUI", "ScrollViewReader", "V"), "14.0"),
    ("swift", ("SwiftUI", "ScrollViewProxy", "V"), "14.0"), ("swift", ("SwiftUI", "ProgressView", "V"), "14.0"),
    ("swift", ("SwiftUI", "Label", "V"), "14.0"), ("swift", ("SwiftUI", "Link", "V"), "14.0"),
    ("swift", ("SwiftUI", "TextEditor", "V"), "14.0"), ("swift", ("SwiftUI", "ColorPicker", "V"), "14.0"),
    ("swift", ("SwiftUI", "Menu", "V"), "14.0"), ("swift", ("SwiftUI", "ToolbarItem", "V"), "14.0"),
    ("swift", ("SwiftUI", "OutlineGroup", "V"), "14.0"), ("swift", ("SwiftUI", "DisclosureGroup", "V"), "14.0"),
    ("swift", ("SwiftUI", "UIApplicationDelegateAdaptor", "V"), "14.0"),
    ("viewmod", "fullScreenCover", "14.0"), ("viewmod", "navigationTitle", "14.0"),
    ("viewmod", "ignoresSafeArea", "14.0"), ("viewmod", "matchedGeometryEffect", "14.0"),
    ("viewmod", "onOpenURL", "14.0"), ("viewmod", "textCase", "14.0"), ("viewmod", "redacted", "14.0"),
    ("swiftraw", "7SwiftUI4ViewPAAE8onChange2of7perform", "14.0", "SwiftUI.View.onChange(of:perform:)"),
    # ---- SwiftUI 15 ----
    ("swift", ("SwiftUI", "AsyncImage", "V"), "15.0"), ("swift", ("SwiftUI", "FocusState", "V"), "15.0"),
    ("swift", ("SwiftUI", "Canvas", "V"), "15.0"), ("swift", ("SwiftUI", "TimelineView", "V"), "15.0"),
    ("swift", ("SwiftUI", "Material", "V"), "15.0"), ("swift", ("SwiftUI", "DismissAction", "V"), "15.0"),
    ("swift", ("SwiftUI", "ButtonRole", "V"), "15.0"), ("swift", ("SwiftUI", "RefreshAction", "V"), "15.0"),
    ("viewmod", "refreshable", "15.0"), ("viewmod", "searchable", "15.0"), ("viewmod", "swipeActions", "15.0"),
    ("viewmod", "safeAreaInset", "15.0"), ("viewmod", "onSubmit", "15.0"), ("viewmod", "submitLabel", "15.0"),
    ("viewmod", "confirmationDialog", "15.0"), ("viewmod", "badge", "15.0"), ("viewmod", "listRowSeparator", "15.0"),
    ("viewmod", "foregroundStyle", "15.0"), ("viewmod", "textSelection", "15.0"),
    ("viewmod", "interactiveDismissDisabled", "15.0"), ("viewmod", "privacySensitive", "15.0"),
    ("swiftraw", "7SwiftUI4ViewPAAE4task8priority", "15.0", "SwiftUI.View.task(priority:_:)"),
    ("swift", ("Foundation", "AttributedString", "V"), "15.0"),
    ("swift", ("StoreKit", "Product", "V"), "15.0"), ("swift", ("StoreKit", "Transaction", "V"), "15.0"),
    # ---- SwiftUI 16 ----
    ("swift", ("SwiftUI", "NavigationStack", "V"), "16.0"), ("swift", ("SwiftUI", "NavigationPath", "V"), "16.0"),
    ("swift", ("SwiftUI", "NavigationSplitView", "V"), "16.0"), ("swift", ("SwiftUI", "PresentationDetent", "V"), "16.0"),
    ("swift", ("SwiftUI", "ShareLink", "V"), "16.0"), ("swift", ("SwiftUI", "ImageRenderer", "C"), "16.0"),
    ("swift", ("SwiftUI", "Grid", "V"), "16.0"), ("swift", ("SwiftUI", "GridRow", "V"), "16.0"),
    ("swift", ("SwiftUI", "ViewThatFits", "V"), "16.0"), ("swift", ("SwiftUI", "AnyLayout", "V"), "16.0"),
    ("swift", ("SwiftUI", "Layout", "P"), "16.0"), ("swift", ("SwiftUI", "LabeledContent", "V"), "16.0"),
    ("swift", ("SwiftUI", "MultiDatePicker", "V"), "16.0"), ("swift", ("SwiftUI", "Gauge", "V"), "16.0"),
    ("swift", ("SwiftUI", "PasteButton", "V"), "16.0"), ("swift", ("SwiftUI", "RenameButton", "V"), "16.0"),
    ("swift", ("SwiftUI", "UIHostingConfiguration", "V"), "16.0"),
    ("viewmod", "navigationDestination", "16.0"), ("viewmod", "presentationDetents", "16.0"),
    ("viewmod", "presentationDragIndicator", "16.0"), ("viewmod", "scrollContentBackground", "16.0"),
    ("viewmod", "toolbarBackground", "16.0"), ("viewmod", "toolbarColorScheme", "16.0"),
    ("viewmod", "scrollDismissesKeyboard", "16.0"), ("viewmod", "scrollIndicators", "16.0"),
    ("viewmod", "fontWeight", "16.0"), ("viewmod", "draggable", "16.0"), ("viewmod", "dropDestination", "16.0"),
    ("viewmod", "presentationBackground", "16.4"), ("viewmod", "presentationCornerRadius", "16.4"),
    ("viewmod", "presentationBackgroundInteraction", "16.4"), ("viewmod", "presentationCompactAdaptation", "16.4"),
    ("viewmod", "scrollBounceBehavior", "16.4"),
    ("swift", ("PhotosUI", "PhotosPicker", "V"), "16.0"),
    ("swift", ("_PhotosUI_SwiftUI", "PhotosPicker", "V"), "16.0"),
    ("swift", ("_StringProcessing", "Regex", "V"), "16.0"),
    ("swiftraw", "s15ContinuousClockV", "16.0", "Swift.ContinuousClock"),
    ("swiftraw", "s15SuspendingClockV", "16.0", "Swift.SuspendingClock"),
    ("swiftraw", "s8DurationV", "16.0", "Swift.Duration"),
    # ---- SwiftUI 17 ----
    ("swift", ("SwiftUI", "ContentUnavailableView", "V"), "17.0"), ("swift", ("SwiftUI", "Bindable", "V"), "17.0"),
    ("swift", ("SwiftUI", "ScrollTransitionPhase", "O"), "17.0"),
    ("viewmod", "scrollPosition", "17.0"), ("viewmod", "sensoryFeedback", "17.0"), ("viewmod", "phaseAnimator", "17.0"),
    ("viewmod", "keyframeAnimator", "17.0"), ("viewmod", "containerRelativeFrame", "17.0"), ("viewmod", "inspector", "17.0"),
    ("viewmod", "scrollTargetBehavior", "17.0"), ("viewmod", "scrollTargetLayout", "17.0"),
    ("viewmod", "scrollClipDisabled", "17.0"), ("viewmod", "contentMargins", "17.0"), ("viewmod", "symbolEffect", "17.0"),
    ("viewmod", "scrollTransition", "17.0"), ("viewmod", "geometryGroup", "17.0"), ("viewmod", "containerBackground", "17.0"),
    ("swiftraw", "7SwiftUI4ViewPAAE8onChange2of7initial_", "17.0", "SwiftUI.View.onChange(of:initial:_:)（双参数）"),
    ("swiftraw", "11Observation10ObservableP", "17.0", "Observation.Observable (@Observable)"),
    # ---- SwiftUI 18 / 26 ----
    ("swift", ("SwiftUI", "MeshGradient", "V"), "18.0"), ("swift", ("SwiftUI", "ScrollPosition", "V"), "18.0"),
    ("swift", ("SwiftUI", "Tab", "V"), "18.0"), ("swift", ("SwiftUI", "TabSection", "V"), "18.0"),
    ("swift", ("SwiftUI", "ZoomNavigationTransition", "V"), "18.0"),
    ("viewmod", "onScrollGeometryChange", "18.0"), ("viewmod", "matchedTransitionSource", "18.0"),
    ("viewmod", "navigationTransition", "18.0"), ("viewmod", "presentationSizing", "18.0"),
    ("viewmod", "glassEffect", "26.0"), ("swift", ("SwiftUI", "GlassEffectContainer", "V"), "26.0"),
    # ---- Objective-C 类 ----
    ("objc", "UIMenu", "13.0"), ("objc", "UIAction", "13.0"), ("objc", "UIContextMenuInteraction", "13.0"),
    ("objc", "UIContextMenuConfiguration", "13.0"), ("objc", "UISearchTextField", "13.0"),
    ("objc", "UICollectionViewCompositionalLayout", "13.0"), ("objc", "UICollectionViewDiffableDataSource", "13.0"),
    ("objc", "UITableViewDiffableDataSource", "13.0"), ("objc", "NSDiffableDataSourceSnapshot", "13.0"),
    ("objc", "UINavigationBarAppearance", "13.0"), ("objc", "UITabBarAppearance", "13.0"),
    ("objc", "UIToolbarAppearance", "13.0"), ("objc", "UIWindowScene", "13.0"), ("objc", "UIScene", "13.0"),
    ("objc", "UISceneConfiguration", "13.0"), ("objc", "UIImageSymbolConfiguration", "13.0"),
    ("objc", "UIFontPickerViewController", "13.0"), ("objc", "UIStatusBarManager", "13.0"),
    ("objc", "UIScreenshotService", "13.0"), ("objc", "UIPointerInteraction", "13.4"),
    ("objc", "ASAuthorizationAppleIDProvider", "13.0"), ("objc", "ASAuthorizationController", "13.0"),
    ("objc", "ASAuthorizationAppleIDButton", "13.0"), ("objc", "ASWebAuthenticationSession", "12.0"),
    ("objc", "BGTaskScheduler", "13.0"), ("objc", "BGAppRefreshTaskRequest", "13.0"),
    ("objc", "BGProcessingTaskRequest", "13.0"), ("objc", "LPLinkView", "13.0"), ("objc", "LPMetadataProvider", "13.0"),
    ("objc", "VNRecognizeTextRequest", "13.0"), ("objc", "VNDocumentCameraViewController", "13.0"),
    ("objc", "PKCanvasView", "13.0"), ("objc", "QLThumbnailGenerator", "13.0"), ("objc", "MXMetricManager", "13.0"),
    ("objc", "CHHapticEngine", "13.0"), ("objc", "NSPersistentCloudKitContainer", "13.0"),
    ("objc", "WKWebpagePreferences", "13.0"),
    ("objc", "PHPickerViewController", "14.0"), ("objc", "PHPickerConfiguration", "14.0"), ("objc", "PHPickerFilter", "14.0"),
    ("objc", "UIColorPickerViewController", "14.0"), ("objc", "UIColorWell", "14.0"), ("objc", "UIDeferredMenuElement", "14.0"),
    ("objc", "UIListContentConfiguration", "14.0"), ("objc", "UIBackgroundConfiguration", "14.0"),
    ("objc", "UICollectionLayoutListConfiguration", "14.0"), ("objc", "UIActivityItemsConfiguration", "14.0"),
    ("objc", "ATTrackingManager", "14.0"), ("objc", "UTType", "14.0"), ("objc", "WKContentWorld", "14.0"),
    ("objc", "WKPDFConfiguration", "14.0"), ("objc", "WKFindConfiguration", "14.0"), ("objc", "SKOverlay", "14.0"),
    ("objc", "AAAttribution", "14.3"),
    ("objc", "UISheetPresentationController", "15.0"), ("objc", "UISheetPresentationControllerDetent", "15.0"),
    ("objc", "UIButtonConfiguration", "15.0"), ("objc", "UIToolTipInteraction", "15.0"),
    ("objc", "NSTextLayoutManager", "15.0"), ("objc", "NSTextContentStorage", "15.0"),
    ("objc", "NSTextAttachmentViewProvider", "15.0"), ("objc", "CLLocationButton", "15.0"),
    ("objc", "UICalendarView", "16.0"), ("objc", "UIEditMenuInteraction", "16.0"), ("objc", "UIFindInteraction", "16.0"),
    ("objc", "UIWindowSceneGeometryPreferencesIOS", "16.0"), ("objc", "UIPageControlTimerProgress", "17.0"),
    ("objc", "UIPasteControl", "16.0"), ("objc", "ASAuthorizationPlatformPublicKeyCredentialProvider", "16.0"),
    ("objc", "SWHighlightCenter", "16.0"),
    ("objc", "UIContentUnavailableView", "17.0"), ("objc", "UIContentUnavailableConfiguration", "17.0"),
    ("objc", "UIHoverStyle", "17.0"),
    ("objc", "UIUpdateLink", "18.0"), ("objc", "UITab", "18.0"), ("objc", "UITabGroup", "18.0"),
    ("objc", "UIZoomTransitionOptions", "18.0"), ("objc", "CNContactAccessButton", "18.0"),
    ("objc", "UIGlassEffect", "26.0"), ("objc", "UIGlassContainerEffect", "26.0"),
]


def _mk_rules():
    rules = []
    for r in SYMBOL_RULES_SRC:
        kind = r[0]
        if kind == "swift":
            mod, name, suf = r[1]
            pat = "%d%s%d%s%s" % (len(mod), mod, len(name), name, suf)
            rules.append(("swift", pat, r[2], "%s.%s" % (mod, name)))
        elif kind == "viewmod":
            pat = "7SwiftUI4ViewPAAE%d%s" % (len(r[1]), r[1])
            rules.append(("swift", pat, r[2], "SwiftUI.View.%s" % r[1]))
        elif kind == "swiftraw":
            rules.append(("swift", r[1], r[2], r[3]))
        elif kind == "objc":
            rules.append(("objc", r[1], r[2], "ObjC 类 " + r[1]))
    return rules


SYMBOL_RULES = _mk_rules()
OBJC_RULES = dict((r[1], r) for r in SYMBOL_RULES if r[0] == "objc")
SWIFT_RULES = [r for r in SYMBOL_RULES if r[0] == "swift"]

# 越狱/注入类动态库（只按库名判断）
INJECT_NAMES = [
    "cydiasubstrate", "libsubstrate", "substrate.dylib", "ellekit", "libellekit", "libhooker",
    "libsubstitute", "substitute", "zxpluginsinject", "libloader", "tweakinject", "frida",
    "fishhook", "rocketbootstrap", "libcycript", "libblackbox", "satella", "flex",
    "libsandy", "sideloadfix", "livecontainer", "alderis", "cephei", "orion",
    "revealserver", "appsync", "libroot", "libkrw", "libdimentio",
]

CAPABILITY_LABELS = {
    "arm64": "64位芯片(arm64)",
    "armv7": "armv7",
    "metal": "Metal GPU",
    "arkit": "ARKit",
    "nfc": "NFC",
    "telephony": "蜂窝电话",
    "gps": "GPS",
    "location-services": "定位服务",
    "wifi": "Wi-Fi",
    "bluetooth-le": "低功耗蓝牙",
    "healthkit": "健康(HealthKit)",
    "gamekit": "Game Center",
    "microphone": "麦克风",
    "still-camera": "相机",
    "video-camera": "摄像",
    "front-facing-camera": "前置相机",
    "accelerometer": "加速计",
    "gyroscope": "陀螺仪",
    "magnetometer": "磁力计",
    "opengles-2": "OpenGL ES 2",
    "opengles-3": "OpenGL ES 3",
    "iphone-ipad-minimum-performance-a12": "至少 A12 芯片",
    "iphone-performance-gaming-tier": "游戏级性能芯片(A17 Pro+)",
}


def export_tables():
    """导出给网页版内核同步使用的版本表字典。"""
    return {
        "TOOL_VERSION": TOOL_VERSION,
        "FRAMEWORK_INTRO": FRAMEWORK_INTRO,
        "SWIFT_LIB_INTRO": SWIFT_LIB_INTRO,
        "SWIFT_LIB_DEFAULT": SWIFT_LIB_DEFAULT,
        "SYMBOL_RULES": [list(r) for r in SYMBOL_RULES],
        "INJECT_NAMES": INJECT_NAMES,
        "CAPABILITY_LABELS": CAPABILITY_LABELS,
    }


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------
def vparse(s):
    if s is None:
        return None
    try:
        parts = [int(x) for x in str(s).strip().split(".") if x != ""]
    except ValueError:
        return None
    if not parts:
        return None
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def vfmt(t):
    if t is None:
        return None
    if t[2]:
        return "%d.%d.%d" % t
    return "%d.%d" % (t[0], t[1])


def vmax(*vs):
    vs = [v for v in vs if v is not None]
    return max(vs) if vs else None


def vnorm(s):
    return vfmt(vparse(s)) if s is not None else None


def mvers(v):  # Mach-O xxxx.yy.zz
    return (v >> 16, (v >> 8) & 0xFF, v & 0xFF)


def nfc(s):
    return unicodedata.normalize("NFC", s)


def hexs(b):
    return b.hex()


def fmt_xcode(code):
    if not code:
        return "None"
    s = str(code).strip()
    if len(s) == 4 and s.isdigit():
        maj = int(s[:2])
        mn = int(s[2])
        pat = int(s[3])
        ver = "%d.%d.%d" % (maj, mn, pat) if pat else "%d.%d" % (maj, mn)
        return "%s (Xcode %s)" % (s, ver)
    return s


def fmt_capabilities(caps):
    if not caps:
        return None
    items = []
    if isinstance(caps, dict):
        for k, v in sorted(caps.items()):
            if v is False:
                continue
            lbl = CAPABILITY_LABELS.get(str(k))
            items.append("%s(%s)" % (k, lbl) if lbl else str(k))
    elif isinstance(caps, list):
        for k in caps:
            ks = str(k)
            lbl = CAPABILITY_LABELS.get(ks)
            items.append("%s(%s)" % (ks, lbl) if lbl else ks)
    return "、".join(items) if items else None


CPU_NAMES = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32"}


def cpu_name(ct, st):
    if ct == 12:
        return {9: "armv7", 11: "armv7s", 6: "armv6", 12: "armv7k"}.get(st & 0xFFFFFF, "arm")
    if ct == 0x0100000C:
        return "arm64e" if (st & 0xFFFFFF) == 2 else "arm64"
    return CPU_NAMES.get(ct, "cpu%d" % ct)


PLATFORMS = {
    1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS", 6: "MacCatalyst",
    7: "iOSSimulator", 8: "tvOSSimulator", 9: "watchOSSimulator", 10: "DriverKit",
    11: "visionOS", 12: "visionOSSimulator",
}

MACHO_MAGICS = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe")


def is_macho(head):
    if len(head) < 8:
        return False
    m = head[:4]
    if m in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return True
    if m in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        n = struct.unpack(">I", head[4:8])[0]
        return 0 < n < 20  # 与 Java class 文件区分
    return False


def read_uleb(d, p):
    r = 0
    s = 0
    lim = len(d)
    while True:
        if p >= lim:
            raise ValueError("ULEB 越界读取")
        b = d[p]
        p += 1
        r |= (b & 0x7F) << s
        s += 7
        if b < 0x80:
            return r, p


def read_sleb(d, p):
    r = 0
    s = 0
    lim = len(d)
    while True:
        if p >= lim:
            raise ValueError("SLEB 越界读取")
        b = d[p]
        p += 1
        r |= (b & 0x7F) << s
        s += 7
        if b < 0x80:
            if b & 0x40:
                r -= (1 << s)
            return r, p


def cstr(d, p, end=None):
    lim = end if end is not None else len(d)
    if p < 0 or p >= lim:
        return ""
    e = d.find(b"\x00", p, lim)
    if e < 0:
        e = lim
    return d[p:e].decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# Mach-O 解析
# ---------------------------------------------------------------------------
LC_REQ_DYLD = 0x80000000
DYLIB_CMDS = {0xC: "load", 0x80000018: "weak", 0x8000001F: "reexport", 0x20: "lazy", 0x80000023: "upward"}


def parse_macho(data):
    """返回 slices 列表；每个 slice 为 dict。"""
    if len(data) < 8:
        return [parse_thin(data, 0, len(data))]
    m = data[:4]
    out = []
    if m in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        is64 = m == b"\xca\xfe\xba\xbf"
        n = struct.unpack(">I", data[4:8])[0]
        if n == 0 or n >= 20:
            return [parse_thin(data, 0, len(data))]
        p = 8
        ent_sz = 32 if is64 else 20
        for _ in range(n):
            if p + ent_sz > len(data):
                break
            if is64:
                ct, st, off, size, align, _r = struct.unpack(">iiQQII", data[p:p + 32])
                p += 32
            else:
                ct, st, off, size, align = struct.unpack(">iiIII", data[p:p + 20])
                p += 20
            out.append(parse_thin(data, off, size))
    else:
        out.append(parse_thin(data, 0, len(data)))
    return out


def parse_thin(data, base, size):
    sl = {
        "arch": "?", "offset": base, "size": size, "filetype": None, "platform": None,
        "minos": None, "sdk": None, "version_source": None, "encrypted": None,
        "dylibs": [], "id_dylib": None, "rpaths": [], "errors": [],
    }
    try:
        _parse_thin(data, base, size, sl)
    except Exception as e:  # 损坏的文件
        sl["errors"].append("解析失败: %s" % e)
    return sl


def _parse_thin(data, base, size, sl):
    if base < 0 or base + 28 > len(data):
        raise ValueError("Mach-O 头部越界")
    end_lim = min(len(data), base + size) if size > 0 else len(data)
    magic = data[base:base + 4]
    if magic == b"\xcf\xfa\xed\xfe":
        is64 = True
    elif magic == b"\xce\xfa\xed\xfe":
        is64 = False
    else:
        raise ValueError("不是 Mach-O")
    hdr_sz = 32 if is64 else 28
    if base + hdr_sz > end_lim:
        raise ValueError("Mach-O 头部不完整")
    ct, st, ft, ncmds, sizeofcmds, flags = struct.unpack("<iiIIII", data[base + 4:base + 28])
    sl["arch"] = cpu_name(ct & 0xFFFFFFFF, st & 0xFFFFFFFF)
    sl["filetype"] = ft
    if ncmds > 100000:
        raise ValueError("load command 数量异常 (%d)" % ncmds)
    p = base + hdr_sz
    cmds_end = min(end_lim, p + sizeofcmds)
    lcs = {}
    dylib_list = []
    segs = []
    for _ in range(ncmds):
        if p + 8 > cmds_end:
            raise ValueError("load command 越界")
        cmd, cmdsize = struct.unpack("<II", data[p:p + 8])
        if cmdsize < 8 or p + cmdsize > end_lim:
            raise ValueError("load command 大小异常")
        c = data[p:p + cmdsize]
        if cmd in DYLIB_CMDS or cmd == 0xD:
            if len(c) >= 12:
                name_off = struct.unpack("<I", c[8:12])[0]
                name = cstr(c, name_off)
                if cmd == 0xD:
                    sl["id_dylib"] = name
                else:
                    dylib_list.append({"path": name, "kind": DYLIB_CMDS[cmd], "weak": cmd == 0x80000018})
        elif cmd == 0x32 and len(c) >= 20:  # LC_BUILD_VERSION
            plat, minos, sdk = struct.unpack("<III", c[8:20])
            if sl["version_source"] != "LC_BUILD_VERSION" or sl["minos"] is None:
                sl["platform"] = PLATFORMS.get(plat, "platform%d" % plat)
                sl["minos"] = vfmt(mvers(minos))
                sl["sdk"] = vfmt(mvers(sdk))
                sl["version_source"] = "LC_BUILD_VERSION"
                sl["minos_fileoff"] = p + 12 - base
        elif cmd in (0x25, 0x2F, 0x24, 0x30) and len(c) >= 16:  # VERSION_MIN_*
            ver, sdk = struct.unpack("<II", c[8:16])
            if sl["minos"] is None:
                sl["platform"] = {0x25: "iOS", 0x2F: "tvOS", 0x24: "macOS", 0x30: "watchOS"}[cmd]
                sl["minos"] = vfmt(mvers(ver))
                sl["sdk"] = vfmt(mvers(sdk))
                sl["version_source"] = "LC_VERSION_MIN_" + {0x25: "IPHONEOS", 0x2F: "TVOS", 0x24: "MACOSX", 0x30: "WATCHOS"}[cmd]
                sl["minos_fileoff"] = p + 8 - base
        elif cmd in (0x21, 0x2C) and len(c) >= 20:  # LC_ENCRYPTION_INFO(_64)
            cryptoff, cryptsize, cryptid = struct.unpack("<III", c[8:20])
            sl["encrypted"] = cryptid
            lcs["crypt"] = (cryptoff, cryptsize, cryptid)
        elif cmd == (0x1C | LC_REQ_DYLD) and len(c) >= 12:  # LC_RPATH
            sl["rpaths"].append(cstr(c, struct.unpack("<I", c[8:12])[0]))
        elif cmd == 0x2 and len(c) >= 24:
            lcs["symtab"] = struct.unpack("<IIII", c[8:24])
        elif cmd in (0x22, 0x80000022) and len(c) >= 48:
            lcs["dyldinfo"] = struct.unpack("<IIIIIIIIII", c[8:48])
        elif cmd == 0x80000034 and len(c) >= 16:
            lcs["chained"] = struct.unpack("<II", c[8:16])
        elif cmd == 0x1D and len(c) >= 16:
            lcs["codesig"] = struct.unpack("<II", c[8:16])
        elif cmd == 0x19 and len(c) >= 56:
            segname = c[8:24].split(b"\0")[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack("<QQQQ", c[24:56])
            segs.append((segname, fileoff, filesize))
        elif cmd == 0x1 and len(c) >= 40:
            segname = c[8:24].split(b"\0")[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack("<IIII", c[24:40])
            segs.append((segname, fileoff, filesize))
        p += cmdsize
    sl["dylibs"] = dylib_list
    sl["load_commands_end"] = hdr_sz + sizeofcmds

    # ---- 导入符号 ----
    imports = {}  # sym -> [ordinal, weak, prio]

    def add(sym, ordv, weak, prio):
        cur = imports.get(sym)
        if cur is None or prio > cur[2] or (prio == cur[2] and cur[1] and not weak):
            imports[sym] = [ordv, weak, prio]

    if "chained" in lcs:
        off, sz = lcs["chained"]
        h = base + off
        if h + 28 <= end_lim:
            ver, starts_off, imp_off, sym_off, imp_cnt, imp_fmt, sym_fmt = struct.unpack("<IIIIIII", data[h:h + 28])
            if sym_fmt != 0:
                sl["errors"].append("chained fixups 符号表被压缩，未解析")
            else:
                q = h + imp_off
                for _ in range(imp_cnt):
                    if imp_fmt == 1 or imp_fmt == 2:
                        step = 4 if imp_fmt == 1 else 8
                        if q + 4 > end_lim:
                            break
                        v = struct.unpack("<I", data[q:q + 4])[0]
                        q += step
                        lo = v & 0xFF
                        weak = bool((v >> 8) & 1)
                        noff = v >> 9
                        ordv = lo - 256 if lo >= 0xF0 else lo
                    elif imp_fmt == 3:
                        if q + 8 > end_lim:
                            break
                        v = struct.unpack("<Q", data[q:q + 8])[0]
                        q += 16
                        lo = v & 0xFFFF
                        weak = bool((v >> 16) & 1)
                        noff = (v >> 32) & 0xFFFFFFFF
                        ordv = lo - 65536 if lo >= 0xFFF0 else lo
                    else:
                        sl["errors"].append("未知 chained import 格式 %d" % imp_fmt)
                        break
                    add(cstr(data, h + sym_off + noff, end_lim), ordv, weak, 2)

    if "dyldinfo" in lcs:
        (ro, rs, bo, bs, wo, ws, lo_, ls, eo, es) = lcs["dyldinfo"]
        # (bo, bs)=bind, (lo_, ls)=lazy_bind, (wo, ws)=weak_bind (always weak)
        for (o, s, force_weak) in ((bo, bs, False), (lo_, ls, False), (wo, ws, True)):
            if not o or not s:
                continue
            d = data[base + o: min(end_lim, base + o + s)]
            q = 0
            ordv = 0
            sym = None
            weak = force_weak
            while q < len(d):
                b = d[q]
                q += 1
                op = b & 0xF0
                imm = b & 0x0F
                if op == 0x00:
                    pass
                elif op == 0x10:
                    ordv = imm
                elif op == 0x20:
                    ordv, q = read_uleb(d, q)
                elif op == 0x30:
                    ordv = 0 if imm == 0 else (imm | 0xF0) - 256
                elif op == 0x40:
                    e = d.find(b"\0", q)
                    if e < 0:
                        e = len(d) - 1
                    sym = d[q:e].decode("utf-8", "replace")
                    q = e + 1
                    weak = force_weak or bool(imm & 1)
                elif op == 0x50:
                    pass
                elif op == 0x60:
                    _, q = read_sleb(d, q)
                elif op == 0x70:
                    _, q = read_uleb(d, q)
                elif op == 0x80:
                    _, q = read_uleb(d, q)
                elif op in (0x90, 0xB0):
                    if sym is not None:
                        add(sym, ordv, weak, 2)
                elif op == 0xA0:
                    _, q = read_uleb(d, q)
                    if sym is not None:
                        add(sym, ordv, weak, 2)
                elif op == 0xC0:
                    _, q = read_uleb(d, q)
                    _, q = read_uleb(d, q)
                    if sym is not None:
                        add(sym, ordv, weak, 2)
                elif op == 0xD0:
                    if imm == 0:
                        _, q = read_uleb(d, q)
                else:
                    break

    if "symtab" in lcs:
        symoff, nsyms, stroff, strsize = lcs["symtab"]
        twolevel = bool(flags & 0x80)
        es = 16 if is64 else 12
        sbase = base + symoff
        strs = data[base + stroff: min(end_lim, base + stroff + strsize)]
        max_syms = max(0, (end_lim - sbase) // es)
        for i in range(min(nsyms, max_syms)):
            e = sbase + i * es
            n_strx, n_type, n_sect, n_desc = struct.unpack("<IBBH", data[e:e + 8])
            if n_type & 0xE0:
                continue
            if (n_type & 0x0E) != 0 or not (n_type & 1):
                continue
            nval = struct.unpack("<Q" if is64 else "<I", data[e + 8:e + es])[0]
            if nval != 0:
                continue
            sym = cstr(strs, n_strx)
            lo = (n_desc >> 8) & 0xFF
            ordv = (lo - 256 if lo >= 0xFE else lo) if twolevel else -2
            add(sym, ordv, bool(n_desc & 0x40), 1)

    sl["_imports"] = imports
    sl["_segs"] = segs
    sl["_lcs"] = lcs
    sl["_is64"] = is64


# ---------------------------------------------------------------------------
# 代码签名
# ---------------------------------------------------------------------------
HASH_FUNCS = {1: ("sha1", 20), 2: ("sha256", 32), 3: ("sha256", 20)}


def hdig(name, b):
    return hashlib.new(name, b).digest()


def der_common_names(blob):
    out = []
    i = 0
    while True:
        i = blob.find(b"\x06\x03\x55\x04\x03", i)
        if i < 0:
            break
        j = i + 5
        if j + 2 <= len(blob) and blob[j] in (0x0C, 0x13, 0x14, 0x16, 0x1E):
            tag = blob[j]
            ln = blob[j + 1]
            if ln < 0x80 and j + 2 + ln <= len(blob):
                raw = blob[j + 2:j + 2 + ln]
                try:
                    s = raw.decode("utf-16-be") if tag == 0x1E else raw.decode("utf-8")
                    if s and s not in out:
                        out.append(s)
                except UnicodeDecodeError:
                    pass
        i = j
    return out


def parse_codesig(data, sl, info_plist_bytes, coderes_bytes):
    """返回签名信息，并校验页哈希 / Info.plist / CodeResources 特殊槽。"""
    res = {"present": False}
    lcs = sl.get("_lcs", {})
    if "codesig" not in lcs:
        return res
    base = sl["offset"]
    off, size = lcs["codesig"]
    blob = data[base + off: base + off + size]
    if len(blob) < 12 or blob[:4] != b"\xfa\xde\x0c\xc0":
        res["present"] = True
        res["error"] = "签名数据损坏"
        return res
    res["present"] = True
    count = struct.unpack(">I", blob[8:12])[0]
    if 12 + count * 8 > len(blob):
        res["error"] = "签名索引越界"
        return res
    cds = []
    cms_len = None
    ents = None
    for i in range(count):
        t, o = struct.unpack(">II", blob[12 + i * 8: 20 + i * 8])
        if o + 8 > len(blob):
            continue
        bm, bl = struct.unpack(">II", blob[o:o + 8])
        b = blob[o:o + bl]
        if bm == 0xFADE0C02:
            cds.append((t, b))
        elif bm == 0xFADE0B01:
            cms_len = bl
            res["signer_names"] = [
                n for n in der_common_names(b)
                if not re.search(r"Certification Authority|Apple Root CA|^Apple Worldwide", n)
            ]
        elif bm == 0xFADE7171:
            ents = b[8:]
    res["cms"] = bool(cms_len and cms_len > 8)
    res["code_directories"] = []
    res["page_mismatch"] = 0
    res["pages_checked"] = 0
    res["first_bad_page"] = None
    res["load_command_page_bad"] = False
    res["info_plist_ok"] = None
    res["resources_ok"] = None
    res["cdhashes"] = []
    crypt = lcs.get("crypt")
    for (t, cd) in cds:
        if len(cd) < 40:
            continue
        (magic, length, version, cflags, hash_off, ident_off, nspecial, ncode, code_limit,
         hash_size, hash_type, platform, page_log) = struct.unpack(">IIIIIIIIIBBBB", cd[:40])
        team = None
        if version >= 0x20200 and len(cd) >= 52:
            team_off = struct.unpack(">I", cd[48:52])[0]
            if team_off:
                team = cstr(cd, team_off)
        if version >= 0x20300 and len(cd) >= 64:
            cl64 = struct.unpack(">Q", cd[56:64])[0]
            if cl64:
                code_limit = cl64
        hf = HASH_FUNCS.get(hash_type)
        info = {
            "slot": t, "version": "0x%x" % version, "hash": hf[0] if hf else "未知(%d)" % hash_type,
            "flags": "0x%x" % cflags, "adhoc": bool(cflags & 2), "identifier": cstr(cd, ident_off),
            "team_id": team, "code_slots": ncode, "page_size": (1 << page_log) if page_log else 0,
        }
        if hf:
            info["cdhash"] = hdig(hf[0], cd)[:20].hex()
            res["cdhashes"].append(info["cdhash"])
            ps = (1 << page_log) if page_log else code_limit
            bad = 0
            first_bad = None
            checked = 0
            for i in range(ncode):
                s = i * ps
                e = min(s + ps, code_limit)
                if crypt and crypt[2] and not (e <= crypt[0] or s >= crypt[0] + crypt[1]):
                    continue  # FairPlay 加密页，无法校验
                want = cd[hash_off + i * hash_size: hash_off + (i + 1) * hash_size]
                got = hdig(hf[0], data[base + s: base + e])[:hash_size]
                checked += 1
                if got != want:
                    bad += 1
                    if first_bad is None:
                        first_bad = i
                    if s < sl["load_commands_end"]:
                        res["load_command_page_bad"] = True
            info["pages_bad"] = bad
            info["pages_checked"] = checked
            res["page_mismatch"] += bad
            res["pages_checked"] += checked
            if first_bad is not None and (res["first_bad_page"] is None or first_bad < res["first_bad_page"]):
                res["first_bad_page"] = first_bad

            def special(n):
                if nspecial < n:
                    return None
                pos = hash_off - n * hash_size
                if pos < 0:
                    return None
                h = cd[pos: pos + hash_size]
                return None if h == b"\0" * hash_size else h

            sp1 = special(1)
            if sp1 is not None and info_plist_bytes is not None:
                ok = hdig(hf[0], info_plist_bytes)[:hash_size] == sp1
                res["info_plist_ok"] = ok if res["info_plist_ok"] in (None, True) else False
            sp3 = special(3)
            if sp3 is not None:
                if coderes_bytes is None:
                    res["resources_ok"] = False
                else:
                    ok = hdig(hf[0], coderes_bytes)[:hash_size] == sp3
                    res["resources_ok"] = ok if res["resources_ok"] in (None, True) else False
        res["code_directories"].append(info)
    if res["code_directories"]:
        main = res["code_directories"][-1]
        res["identifier"] = main["identifier"]
        res["team_id"] = main["team_id"]
        res["adhoc"] = any(c["adhoc"] for c in res["code_directories"]) or not res["cms"]
    if ents:
        try:
            e = plistlib.loads(ents)
            if isinstance(e, dict):
                res["entitlements_keys"] = sorted(e.keys())
                if "application-identifier" in e:
                    res["application_identifier"] = e["application-identifier"]
        except Exception:
            pass
    return res


# ---------------------------------------------------------------------------
# 依赖推算
# ---------------------------------------------------------------------------
def lib_floor(path):
    if path.startswith("/System/Library/Frameworks/"):
        n = path[len("/System/Library/Frameworks/"):].split("/")[0]
        if n.endswith(".framework"):
            n = n[:-10]
            v = FRAMEWORK_INTRO.get(n)
            if v:
                return v, "系统框架 %s" % n
    if path.startswith("/usr/lib/swift/"):
        n = path[len("/usr/lib/swift/"):]
        return SWIFT_LIB_INTRO.get(n, SWIFT_LIB_DEFAULT), "Swift 系统库 %s" % n
    return None, None


def swift_match(sym, pat):
    i = sym.find(pat)
    while i >= 0:
        if i == 0 or not sym[i - 1].isdigit():
            return True
        i = sym.find(pat, i + 1)
    return False


def dependency_floor(sl):
    """返回 (floor, hits, strong_count, weak_count)。"""
    dylibs = sl["dylibs"]
    hits = {}

    def hit(ver, kind, name, detail):
        cur = hits.get(name)
        if cur is None or vparse(ver) > vparse(cur["version"]) or (ver == cur["version"] and detail < cur["detail"]):
            hits[name] = {"version": vnorm(ver), "kind": kind, "name": name, "detail": detail}

    for d in dylibs:
        if d["weak"]:
            continue
        v, desc = lib_floor(d["path"])
        if v:
            hit(v, "framework", desc, d["path"])
    strong = 0
    weak = 0
    for sym, (ordv, w, _p) in sl.get("_imports", {}).items():
        libweak = (ordv == -3)  # BIND_SPECIAL_DYLIB_WEAK_LOOKUP
        if 1 <= ordv <= len(dylibs):
            libweak = dylibs[ordv - 1]["weak"]
        if w or libweak:
            weak += 1
            continue
        strong += 1
        s = sym[1:] if sym.startswith("_") else sym
        if s.startswith("OBJC_CLASS_$_") or s.startswith("OBJC_METACLASS_$_"):
            cn = s.split("$_", 1)[1]
            r = OBJC_RULES.get(cn)
            if r:
                hit(r[2], "symbol", r[3], sym)
            continue
        if s.startswith("$s") or s.startswith("$S"):
            for r in SWIFT_RULES:
                if swift_match(s, r[1]):
                    hit(r[2], "symbol", r[3], sym)
    lst = sorted(hits.values(), key=lambda h: (tuple(-x for x in vparse(h["version"])), h["name"]))
    floor = vfmt(vmax(*[vparse(h["version"]) for h in lst])) if lst else None
    return floor, lst, strong, weak


# ---------------------------------------------------------------------------
# 描述文件
# ---------------------------------------------------------------------------
def parse_mobileprovision(b):
    s = b.find(b"<?xml")
    e = b.find(b"</plist>")
    if s < 0 or e < 0:
        return None
    try:
        p = plistlib.loads(b[s:e + 8])
    except Exception:
        return None
    if not isinstance(p, dict):
        return None

    def dt(x):
        if isinstance(x, datetime.datetime):
            return x.strftime("%Y-%m-%d")
        return str(x)[:10] if x is not None else None

    ent = p.get("Entitlements", {}) or {}
    out = {
        "name": p.get("Name"), "team_name": p.get("TeamName"),
        "team_id": (p.get("TeamIdentifier") or [None])[0], "app_id_name": p.get("AppIDName"),
        "creation_date": dt(p.get("CreationDate")), "expiration_date": dt(p.get("ExpirationDate")),
        "provisions_all_devices": bool(p.get("ProvisionsAllDevices")),
        "device_count": len(p.get("ProvisionedDevices") or []),
        "application_identifier": ent.get("application-identifier"),
        "get_task_allow": ent.get("get-task-allow"),
    }
    if out["provisions_all_devices"]:
        out["type"] = "企业证书 (In-House)"
    elif out["device_count"] and out["get_task_allow"]:
        out["type"] = "开发证书 (Development)"
    elif out["device_count"]:
        out["type"] = "Ad Hoc"
    else:
        out["type"] = "App Store / 其他"
    return out


# ---------------------------------------------------------------------------
# iPA 分析（流式低内存 + --no-hash 极速跳过非 Mach-O）
# ---------------------------------------------------------------------------
BUNDLE_EXTS = (".app", ".appex", ".framework", ".xpc", ".bundle")
CHUNK_SIZE = 1024 * 1024


def bundle_kind(rel):
    last = rel.rstrip("/").split("/")[-1]
    if last.endswith(".appex"):
        return "扩展 (appex)"
    if last.endswith(".framework"):
        return "框架"
    if last.endswith(".app"):
        return "主程序" if rel.count(".app/") == 0 else "嵌套 App"
    if last.endswith(".xpc"):
        return "XPC"
    return "资源包"


def scope_of(app_root, path):
    """返回二进制所属作用域：'app' 表示会随主程序加载；扩展/手表 App 单独计算。"""
    rel = path[len(app_root):]
    parts = rel.split("/")
    for i, p in enumerate(parts[:-1]):
        if p.endswith(".appex") or (p.endswith(".app") and i > 0) or (p in ("Watch", "AppClips") and i == 0):
            if p in ("Watch", "AppClips"):
                if i + 1 < len(parts) - 1:
                    return app_root + "/".join(parts[:i + 2])
                continue
            return app_root + "/".join(parts[:i + 1])
    return "app"


def read_zip_name(info):
    n = info.filename
    if not (info.flag_bits & 0x800):
        try:
            n = n.encode("cp437").decode("utf-8")
        except Exception:
            pass
    return nfc(n)


def _need_meta_bytes(rel, base):
    if base == "Info.plist" or base == "embedded.mobileprovision":
        return True
    if base == "CodeResources" and (rel == "_CodeSignature/CodeResources" or rel.endswith("/_CodeSignature/CodeResources")):
        return True
    return False


def analyze_ipa(path, verify_hashes=True, target_version=None):
    R = {
        "file": os.path.basename(path), "size": os.path.getsize(path),
        "tool_version": TOOL_VERSION, "errors": [], "warnings": [],
    }
    with zipfile.ZipFile(path) as z:
        entries = {}  # name -> info
        for info in z.infolist():
            n = read_zip_name(info)
            if n.endswith("/"):
                continue
            entries[n] = info
        names = sorted(entries)
        apps = sorted(set(m.group(1) for m in (re.match(r"^(Payload/[^/]+\.app/)", n) for n in names) if m))
        if not apps:
            raise ValueError("压缩包里没有 Payload/*.app，不是有效的 iPA")
        app_root = apps[0]
        if len(apps) > 1:
            R["warnings"].append("Payload 下有多个 .app，只分析 %s" % app_root)
        R["ipa_extras"] = [n for n in names if not n.startswith("Payload/")]

        # 流式读取：低内存算哈希；--no-hash 时仅读前 8 字节探测 Mach-O，跳过普通资源完整解压
        files = {}   # rel(相对 app_root) -> {sha1, sha256, size, link, macho}
        keep = {}    # rel -> bytes（仅保留必需元数据 + Mach-O）
        for n in names:
            if not n.startswith(app_root):
                continue
            rel = n[len(app_root):]
            info = entries[n]
            is_link = ((info.external_attr >> 16) & 0o170000) == 0o120000
            base = rel.split("/")[-1]
            meta_want = _need_meta_bytes(rel, base)
            need_hash = verify_hashes or (base in ("Info.plist", "CodeResources") and meta_want)

            with z.open(info) as fp:
                head = fp.read(8)
                macho = (not is_link) and is_macho(head)
                want = meta_want or macho
                f = {"size": info.file_size, "link": is_link}
                if macho:
                    f["macho"] = True
                if not want and not need_hash:
                    files[rel] = f
                    continue
                h1 = hashlib.sha1(head) if need_hash else None
                h2 = hashlib.sha256(head) if need_hash else None
                buf = [head] if want else None
                total = len(head)
                while True:
                    chunk = fp.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if need_hash:
                        h1.update(chunk)
                        h2.update(chunk)
                    if want:
                        buf.append(chunk)
                f["size"] = total
                if need_hash:
                    f["sha1"] = h1.digest()
                    f["sha256"] = h2.digest()
                if want:
                    keep[rel] = b"".join(buf)
                files[rel] = f

    def load_plist(rel):
        b = keep.get(rel)
        if b is None:
            return None
        try:
            return plistlib.loads(b)
        except Exception as e:
            R["warnings"].append("%s 解析失败: %s" % (rel, e))
            return None

    # ---- bundles ----
    bundle_dirs = set([""])
    for rel in files:
        parts = rel.split("/")
        for i in range(len(parts) - 1):
            if parts[i].endswith(BUNDLE_EXTS):
                bundle_dirs.add("/".join(parts[:i + 1]) + "/")
    bundles = []
    for bd in sorted(bundle_dirs):
        pl = load_plist(bd + "Info.plist")
        has_sig = (bd + "_CodeSignature/CodeResources") in files
        if pl is None and not has_sig:
            continue
        pl = pl if isinstance(pl, dict) else {}
        b = {
            "path": bd or "(主程序根目录)", "dir": bd, "kind": bundle_kind(app_root + bd) if bd else "主程序",
            "bundle_id": pl.get("CFBundleIdentifier"), "executable": pl.get("CFBundleExecutable"),
            "minimum_os": pl.get("MinimumOSVersion"), "has_signature": has_sig,
        }
        bundles.append(b)
    main_pl = load_plist("Info.plist") or {}
    if not isinstance(main_pl, dict):
        main_pl = {}

    def s(x):
        return None if x is None else str(x)

    udc = main_pl.get("UIRequiredDeviceCapabilities")
    if isinstance(udc, dict):
        udc_norm = sorted(str(k) for k, v in udc.items() if v is not False)
    elif isinstance(udc, list):
        udc_norm = [str(x) for x in udc]
    else:
        udc_norm = None

    R["app"] = {
        "bundle_path": app_root,
        "name": s(main_pl.get("CFBundleDisplayName") or main_pl.get("CFBundleName")),
        "bundle_id": s(main_pl.get("CFBundleIdentifier")),
        "version": s(main_pl.get("CFBundleShortVersionString")),
        "build": s(main_pl.get("CFBundleVersion")),
        "executable": s(main_pl.get("CFBundleExecutable")),
        "MinimumOSVersion": s(main_pl.get("MinimumOSVersion")),
        "LSMinimumSystemVersion": s(main_pl.get("LSMinimumSystemVersion")),
        "UIDeviceFamily": [
            int(x) for x in (main_pl.get("UIDeviceFamily") or [])
            if isinstance(x, (int, str)) and str(x).isdigit()
        ],
        "DTSDKName": s(main_pl.get("DTSDKName")),
        "DTPlatformVersion": s(main_pl.get("DTPlatformVersion")),
        "DTXcode": s(main_pl.get("DTXcode")),
        "DTXcodeBuild": s(main_pl.get("DTXcodeBuild")),
        "BuildMachineOSBuild": s(main_pl.get("BuildMachineOSBuild")),
        "UIRequiredDeviceCapabilities": udc_norm,
    }
    R["bundles"] = [{k: v for k, v in b.items() if k != "dir"} for b in bundles]

    # ---- Mach-O 二进制 ----
    exe_of_bundle = {}
    for b in bundles:
        if b["executable"]:
            exe_of_bundle[b["dir"] + str(b["executable"])] = b
    binaries = []
    main_exe_name = R["app"]["executable"]
    for rel in sorted(r for r, f in files.items() if f.get("macho")):
        data = keep[rel]
        bnd = exe_of_bundle.get(rel)
        slices = parse_macho(data)
        bin_ = {
            "path": rel, "scope": scope_of("", rel), "bundle": bnd["dir"] if bnd else None,
            "is_main": bool(main_exe_name) and rel == main_exe_name, "slices": [],
        }
        if bnd:
            ip = keep.get(bnd["dir"] + "Info.plist")
            cr = keep.get(bnd["dir"] + "_CodeSignature/CodeResources")
        else:
            ip = None
            cr = None
        for sl in slices:
            floor, hits, nstrong, nweak = dependency_floor(sl) if "_imports" in sl else (None, [], 0, 0)
            sig = parse_codesig(data, sl, ip, cr) if "_lcs" in sl else {"present": False}
            o = {
                "arch": sl["arch"], "filetype": sl["filetype"], "platform": sl["platform"], "minos": sl["minos"],
                "sdk": sl["sdk"], "version_source": sl["version_source"], "encrypted": sl["encrypted"],
                "dylibs": sl["dylibs"], "rpaths": sl["rpaths"], "strong_imports": nstrong, "weak_imports": nweak,
                "dep_floor": floor, "dep_hits": hits, "signature": sig, "errors": sl["errors"],
            }
            bin_["slices"].append(o)
        binaries.append(bin_)
    R["binaries"] = binaries

    # ---- CodeResources 校验 ----
    cr_results = []
    for b in bundles:
        crb = keep.get(b["dir"] + "_CodeSignature/CodeResources")
        if crb is None:
            continue
        r = {
            "bundle": b["dir"] or "(主程序)", "checked": 0, "mismatched": [], "missing": [], "extra": [],
            "verified": verify_hashes,
        }
        try:
            cr = plistlib.loads(crb)
            if not isinstance(cr, dict):
                raise ValueError("CodeResources 根对象不是字典")
        except Exception as e:
            r["error"] = "CodeResources 解析失败: %s" % e
            cr_results.append(r)
            continue
        f1 = cr.get("files") or {}
        f2 = cr.get("files2") or {}
        listed = set()
        nested_dirs = []

        def check(key, val, prefer256):
            key_n = nfc(key)
            full = b["dir"] + key_n
            listed.add(full)
            optional = False
            h1 = h2 = None
            if isinstance(val, bytes):
                h1 = val
            elif isinstance(val, dict):
                optional = bool(val.get("optional"))
                if "symlink" in val:
                    return
                if "cdhash" in val:
                    nested_dirs.append(full + "/")
                    nb = next((x for x in bundles if x["dir"] == full + "/"), None)
                    want = val["cdhash"].hex()
                    if nb and nb["executable"]:
                        exe = nb["dir"] + str(nb["executable"])
                        bb = next((x for x in binaries if x["path"] == exe), None)
                        r["checked"] += 1
                        if not bb or not any(want in sl_["signature"].get("cdhashes", []) for sl_ in bb["slices"]):
                            r["mismatched"].append(key_n + "（嵌套代码 cdhash 不符）")
                    elif full in files:
                        bb = next((x for x in binaries if x["path"] == full), None)
                        r["checked"] += 1
                        if not bb or not any(want in sl_["signature"].get("cdhashes", []) for sl_ in bb["slices"]):
                            r["mismatched"].append(key_n + "（嵌套代码 cdhash 不符）")
                    return
                h1 = val.get("hash")
                h2 = val.get("hash2")
            fi = files.get(full)
            if fi is None:
                if not optional:
                    r["missing"].append(key_n)
                return
            if fi.get("link") or (not verify_hashes and "sha1" not in fi):
                return
            r["checked"] += 1
            if h2 is not None and prefer256:
                if fi["sha256"] != h2:
                    r["mismatched"].append(key_n)
            elif h1 is not None:
                if fi["sha1"] != h1:
                    r["mismatched"].append(key_n)

        for k, v in sorted(f2.items()):
            check(k, v, True)
        for k, v in sorted(f1.items()):
            if b["dir"] + nfc(k) in listed:
                continue
            check(k, v, False)

        omit = []
        for pat, rule in (cr.get("rules2") or {}).items():
            if isinstance(rule, dict) and rule.get("omit"):
                try:
                    omit.append(re.compile(pat))
                except re.error:
                    pass
        exe = b["dir"] + str(b["executable"]) if b["executable"] else None
        other_sig_dirs = [
            x["dir"] for x in bundles
            if x["has_signature"] and x["dir"] != b["dir"] and x["dir"].startswith(b["dir"])
        ]
        for full in sorted(files):
            if not full.startswith(b["dir"]):
                continue
            if full in listed or full == exe:
                continue
            sub = full[len(b["dir"]):]
            if sub.startswith("_CodeSignature/"):
                continue
            if any(full.startswith(nd) for nd in nested_dirs):
                continue
            if any(full.startswith(od) for od in other_sig_dirs):
                continue
            if any(p.search(sub) for p in omit):
                continue
            r["extra"].append(sub + ("（Mach-O）" if files[full].get("macho") else ""))
        cr_results.append(r)
    R["code_resources"] = cr_results

    # ---- 描述文件 ----
    mp = keep.get("embedded.mobileprovision")
    R["provisioning"] = parse_mobileprovision(mp) if mp else None

    # ---- 注入 / 签名工具痕迹 ----
    markers = []
    for bb in binaries:
        for sl in bb["slices"][:1]:
            for d in sl["dylibs"]:
                low = d["path"].lower().split("/")[-1]
                if any(k in low for k in INJECT_NAMES) and not d["path"].startswith("/System/") and not d["path"].startswith("/usr/lib/"):
                    markers.append("%s 加载了注入/Hook 库: %s" % (bb["path"], d["path"]))
                elif d["path"].startswith(("/Library/", "/var/jb/", "/usr/lib/TweakInject", "/Library/MobileSubstrate")):
                    markers.append("%s 加载了越狱环境路径的库: %s" % (bb["path"], d["path"]))
    alt = sorted(k for k in main_pl.keys() if isinstance(k, str) and k.startswith("ALT") and k[3:4].isupper())
    if alt:
        markers.append("Info.plist 含 AltStore/SideStore 写入的键: %s" % ", ".join(alt))
    if "LCAppGroupID" in main_pl:
        markers.append("Info.plist 含 LiveContainer 写入的键: LCAppGroupID")
    if "SignerIdentity" in main_pl:
        markers.append("Info.plist 含 SignerIdentity 键（早期破解/重签工具常见）")
    if any(n.startswith(app_root + "SC_Info/") for n in names):
        markers.append("含 SC_Info（App Store 原包的 FairPlay 数据）")
    if "iTunesMetadata.plist" in names:
        markers.append("iPA 根目录有 iTunesMetadata.plist（从 App Store 导出的包）")
    R["markers"] = markers

    R["verdict"] = make_verdict(R)
    if target_version:
        R["verdict"]["target_compat"] = check_target_compat(R, target_version)
    return R


BACKUP_EXTS = (".bak", ".orig", ".old", ".disabled")


def fmt_platform(p):
    if p == "iOS":
        return "iOS/iPadOS"
    return p or "?"


def relevant_slices(bb):
    """优先选取 iOS/iPadOS 真机切片（非真机切片不污染版本计算），再优先 arm64。"""
    if not bb or not bb.get("slices"):
        return []
    ios_sl = [s for s in bb["slices"] if s["platform"] in (None, "iOS")]
    pool = ios_sl if ios_sl else bb["slices"]
    arm = [s for s in pool if s["arch"] == "arm64"]
    return arm if arm else pool


def _norm_rel_path(p):
    parts = []
    for seg in p.replace("\\", "/").split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def _resolve_dylib_target(dpath, cur_path, cur_rpaths, main_rpaths, by_path):
    if not dpath or dpath.startswith(("/System/", "/usr/lib/", "/Library/", "/var/")):
        return None
    cur_dir = cur_path.rsplit("/", 1)[0] if "/" in cur_path else ""

    def expand_base(raw):
        if raw.startswith("@executable_path/"):
            return _norm_rel_path(raw[len("@executable_path/"):])
        if raw == "@executable_path":
            return ""
        if raw.startswith("@loader_path/"):
            rest = raw[len("@loader_path/"):]
            return _norm_rel_path((cur_dir + "/" + rest) if cur_dir else rest)
        if raw == "@loader_path":
            return cur_dir
        return _norm_rel_path(raw)

    if dpath.startswith("@executable_path/") or dpath.startswith("@loader_path/"):
        cand = expand_base(dpath)
        return cand if cand in by_path else None
    if dpath.startswith("@rpath/"):
        rest = dpath[len("@rpath/"):]
        rpaths = []
        for rp in list(cur_rpaths) + list(main_rpaths) + ["@executable_path/Frameworks", "@loader_path/Frameworks", ""]:
            if rp not in rpaths:
                rpaths.append(rp)
        for rp in rpaths:
            base = expand_base(rp)
            cand = _norm_rel_path((base + "/" + rest) if base else rest)
            if cand in by_path:
                return cand
        return None
    cand = _norm_rel_path(dpath)
    return cand if cand in by_path else None


def classify_app_binaries(app_bins, main):
    """从主程序出发按静态加载图分类：main / strong / weak / unreferenced。"""
    if not main:
        for b in app_bins:
            low = b["path"].lower()
            b["load_role"] = "unreferenced" if low.endswith(BACKUP_EXTS) else "strong"
        return
    by_path = {b["path"]: b for b in app_bins}
    main_rpaths = []
    for s in relevant_slices(main):
        for rp in s.get("rpaths") or []:
            if rp not in main_rpaths:
                main_rpaths.append(rp)

    def edges(b):
        out = []
        seen_e = set()
        for s in relevant_slices(b):
            cur_rpaths = s.get("rpaths") or []
            for d in s.get("dylibs") or []:
                tgt = _resolve_dylib_target(d["path"], b["path"], cur_rpaths, main_rpaths, by_path)
                if tgt and (tgt, bool(d["weak"])) not in seen_e:
                    seen_e.add((tgt, bool(d["weak"])))
                    out.append((tgt, bool(d["weak"])))
        return out

    strong_set = set([main["path"]])
    q = [main["path"]]
    while q:
        cp = q.pop(0)
        for tgt, is_weak in edges(by_path[cp]):
            if not is_weak and tgt not in strong_set:
                strong_set.add(tgt)
                q.append(tgt)

    weak_set = set()
    wq = []
    for cp in list(strong_set):
        for tgt, is_weak in edges(by_path[cp]):
            if is_weak and tgt not in strong_set and tgt not in weak_set:
                weak_set.add(tgt)
                wq.append(tgt)
    while wq:
        cp = wq.pop(0)
        for tgt, _is_weak in edges(by_path[cp]):
            if tgt not in strong_set and tgt not in weak_set:
                weak_set.add(tgt)
                wq.append(tgt)

    for b in app_bins:
        if b["path"] == main["path"]:
            b["load_role"] = "main"
        elif b["path"] in strong_set:
            b["load_role"] = "strong"
        elif b["path"] in weak_set:
            b["load_role"] = "weak"
        else:
            b["load_role"] = "unreferenced"


def check_target_compat(R, target_ver):
    """评估当前 iPA 在目标系统版本上的安装与运行兼容性。"""
    tv = vparse(target_ver)
    if tv is None:
        return {"target": str(target_ver), "status": "unknown", "label": "目标版本格式无效", "detail": "", "blockers": []}
    V = R["verdict"]
    dec = vparse(V.get("declared"))
    bmin = vparse(V.get("binary"))
    dep = vparse(V.get("dependency"))
    tstr = vfmt(tv)
    if dec is None and bmin is None and dep is None:
        return {"target": tstr, "status": "unknown", "label": "版本信息不足", "detail": "未能解析出有效的系统版本要求", "blockers": []}
    if dep is not None and tv < dep:
        blockers = [h["name"] + " (" + h["version"] + "+)" for h in V.get("top", []) if vparse(h["version"]) and vparse(h["version"]) > tv][:6]
        detail = "强链接了高于系统 %s 的系统接口（%s），即使改低 Info.plist 安装也会启动闪退" % (tstr, "、".join(blockers[:4]) or ("≥ " + V.get("dependency")))
        return {"target": tstr, "status": "incompatible", "label": "不支持系统 %s（会闪退）" % tstr, "detail": detail, "blockers": blockers}
    if bmin is not None and tv < bmin:
        src = V.get("binary_source")
        src_hint = "（来自 %s）" % src if src else ""
        detail = "已收录的强链接接口未超过系统 %s，但二进制编译最低版本（minos）为 %s%s；若程序调用了未收录的高版本接口或运行时方法，强行安装存在闪退风险" % (tstr, V.get("binary"), src_hint)
        return {"target": tstr, "status": "binary_higher", "label": "不建议在系统 %s 运行（低于编译最低版本）" % tstr, "detail": detail, "blockers": []}
    if dec is not None and tv < dec:
        detail = "Info.plist 声明要求系统 %s（直接安装会被系统拦截），但二进制最低版本与已知强链接依赖均不高于系统 %s，改低 Info.plist 并重签后有望运行（仍以实测为准）" % (
            V.get("declared"), tstr
        )
        return {"target": tstr, "status": "plist_only", "label": "需改低 Info.plist 后有望在系统 %s 运行" % tstr, "detail": detail, "blockers": []}
    detail = "声明版本、二进制最低版本与已知强链接依赖均满足系统 %s，可直接安装（未收录接口或运行时方法以实测为准）" % tstr
    return {"target": tstr, "status": "compatible", "label": "支持系统 %s（可直接安装）" % tstr, "detail": detail, "blockers": []}


def make_verdict(R):
    V = {"reasons_yes": [], "reasons_suspect": [], "compat_warnings": [], "other_changes": [], "notes": []}
    app = R["app"]
    declared = vparse(app["MinimumOSVersion"])
    V["declared"] = vfmt(declared)
    app_bins = [b for b in R["binaries"] if b["scope"] == "app"]
    main = next((b for b in R["binaries"] if b["is_main"]), None)
    classify_app_binaries(app_bins, main)
    required_bins = [b for b in app_bins if b.get("load_role") in ("main", "strong")]
    weak_bins = [b for b in app_bins if b.get("load_role") == "weak"]
    unref_bins = [b for b in app_bins if b.get("load_role") == "unreferenced"]

    bmin = None
    bmin_src = None
    dmin = None
    dmin_src = None
    tops = {}
    dep_conflicts = []
    for b in required_bins:
        for s in b["slices"]:
            if s["platform"] and s["platform"] not in ("iOS",):
                V["notes"].append("%s [%s] 平台为 %s，不是 iPhone/iPad 真机" % (b["path"], s["arch"], s["platform"]))
        for s in relevant_slices(b):
            if s["filetype"] in (2, 6, 8):
                mv = vparse(s["minos"])
                if mv is not None and (bmin is None or mv > bmin or (mv == bmin and b["is_main"])):
                    bmin = mv
                    bmin_src = b["path"]
            sf = vparse(s["dep_floor"])
            if sf is not None and (dmin is None or sf > dmin or (sf == dmin and b["is_main"])):
                dmin = sf
                dmin_src = b["path"]
            for h in s["dep_hits"]:
                k = h["name"]
                cur = tops.get(k)
                if cur is None or vparse(h["version"]) > vparse(cur["version"]):
                    tops[k] = dict(h, binary=b["path"])
            sm = vparse(s["minos"])
            if sm and sf and sf > sm:
                offenders = [h["name"] for h in s["dep_hits"] if vparse(h["version"]) > sm][:5]
                dep_conflicts.append((b, s))
                V["compat_warnings"].append(
                    "%s [%s] 二进制 minos 为 %s，但强链接了需要系统 %s 及以上的接口（%s）。可能是工具把二进制里的 minos 改低了，也可能是开发者链接了按更高部署目标编译的静态库/Pod；无论哪种，在低于 %s 的系统上启动时都会因找不到符号而闪退"
                    % (b["path"], s["arch"], vfmt(sm), vfmt(sf), "、".join(offenders), vfmt(sf))
                )
    V["binary"] = vfmt(bmin)
    V["binary_source"] = bmin_src
    V["dependency"] = vfmt(dmin)
    V["dependency_source"] = dmin_src

    wbmin = None
    wbmin_src = None
    wdmin = None
    wdmin_src = None
    for b in weak_bins:
        for s in relevant_slices(b):
            if s["filetype"] in (2, 6, 8):
                mv = vparse(s["minos"])
                if mv is not None and (wbmin is None or mv > wbmin):
                    wbmin = mv
                    wbmin_src = b["path"]
            sf = vparse(s["dep_floor"])
            if sf is not None and (wdmin is None or sf > wdmin):
                wdmin = sf
                wdmin_src = b["path"]
    V["weak_binary"] = vfmt(wbmin)
    V["weak_binary_source"] = wbmin_src
    V["weak_dependency"] = vfmt(wdmin)
    V["weak_dependency_source"] = wdmin_src
    if weak_bins and (wbmin or wdmin):
        wb_txt = ("%s [%s]" % (vfmt(wbmin), wbmin_src)) if wbmin else "无"
        wd_txt = ("%s [%s]" % (vfmt(wdmin), wdmin_src)) if wdmin else "无"
        V["notes"].append(
            "弱加载/注入库另计（共 %d 个，不计入主程序最低版本）：二进制最高 %s / 已知强链接依赖最高 %s"
            % (len(weak_bins), wb_txt, wd_txt)
        )
    non_bak_unref = [b for b in unref_bins if not b["path"].lower().endswith(BACKUP_EXTS)]
    if non_bak_unref:
        V["notes"].append(
            "另有 %d 个未静态引用的包内二进制（可能按需动态加载或为冗余文件，未计入主程序统计）"
            % len(non_bak_unref)
        )

    main_slices = relevant_slices(main) if main else []
    main_min = vmax(*[vparse(s["minos"]) for s in main_slices]) if main_slices else None
    if app["MinimumOSVersion"] is None and main_min:
        V["reasons_suspect"].append("Info.plist 中没有 MinimumOSVersion 键（可能被工具删除），二进制要求 %s" % vfmt(main_min))
    if declared and main_min and declared < main_min:
        V["reasons_yes"].append(
            "Info.plist 声明的 MinimumOSVersion=%s 低于主程序二进制编译时写入的 minos=%s → Info.plist 被改过（自签工具“解除版本限制”的典型做法）"
            % (vfmt(declared), vfmt(main_min))
        )
    if declared and main_min and declared > main_min:
        V["notes"].append("Info.plist 声明 %s 高于二进制 minos %s（开发者手动提高了限制，或 plist 被改高）" % (vfmt(declared), vfmt(main_min)))
    # 扩展
    for b in R["bundles"]:
        if b["kind"].startswith("扩展") or b["kind"] == "嵌套 App":
            exe = (b["path"] + str(b["executable"])) if b["executable"] else None
            bb = next((x for x in R["binaries"] if x["path"] == exe), None)
            if not bb:
                continue
            bsl = relevant_slices(bb)
            em = vmax(*[vparse(s["minos"]) for s in bsl]) if bsl else None
            ed = vparse(b["minimum_os"])
            if ed and em and ed < em:
                V["reasons_yes"].append("%s 的 Info.plist MinimumOSVersion=%s 低于其二进制 minos=%s" % (b["path"], vfmt(ed), vfmt(em)))
            ef = vmax(*[vparse(s["dep_floor"]) for s in bsl]) if bsl else None
            if em and ef and ef > em:
                V["compat_warnings"].append(
                    "%s 二进制 minos=%s 但强链接了需要系统 %s 及以上的接口，该扩展在低于 %s 的系统上无法加载"
                    % (bb["path"], vfmt(em), vfmt(ef), vfmt(ef))
                )
            V["notes"].append(
                "扩展 %s 单独计算：声明 %s / 二进制 %s / 已知依赖 %s（扩展不影响主程序能否启动）"
                % (b["path"], vfmt(ed) or "无", vfmt(em) or "无", vfmt(ef) or "无")
            )
    # 签名
    sig = main_slices[0]["signature"] if main_slices else None
    V["signed"] = bool(sig and sig.get("present"))
    if not V["signed"]:
        V["notes"].append("主程序没有代码签名（未签名包），无法用签名校验是否被改，只能依据版本一致性和依赖推断")
    else:
        for s in (main["slices"] if main else []):
            sg = s["signature"]
            if sg.get("page_mismatch"):
                msg = "主程序 [%s] 有 %d 个代码页与签名中的哈希不符（从第 %d 页起）%s → 可执行文件在签名后被修改" % (
                    s["arch"], sg["page_mismatch"], sg["first_bad_page"] + 1,
                    "，包含 load commands 所在页（minos 就写在这里）" if sg["load_command_page_bad"] else "",
                )
                (V["reasons_suspect"] if sg["load_command_page_bad"] else V["other_changes"]).append(msg)
            if sg.get("info_plist_ok") is False:
                V["reasons_suspect"].append("主程序 [%s] 签名里记录的 Info.plist 哈希与实际不符 → Info.plist 在签名后被修改" % s["arch"])
            if sg.get("resources_ok") is False:
                V["reasons_suspect"].append("主程序 [%s] 签名里记录的 CodeResources 哈希与实际不符" % s["arch"])
        for b in R["binaries"]:
            if b["is_main"]:
                continue
            for s in b["slices"]:
                sg = s["signature"]
                if sg.get("page_mismatch"):
                    (V["reasons_suspect"] if sg["load_command_page_bad"] else V["other_changes"]).append(
                        "%s [%s] 有 %d 个代码页与签名哈希不符%s"
                        % (b["path"], s["arch"], sg["page_mismatch"], "（含 load commands 页）" if sg["load_command_page_bad"] else "")
                    )
        if sig.get("adhoc"):
            V["notes"].append("主程序是 ad-hoc 签名（无证书），常见于 TrollStore / 自签工具输出或未正式签名的包")
    for c in R["code_resources"]:
        if c.get("mismatched"):
            ex = c["mismatched"][:5]
            plist_hit = any(x.split("/")[-1] == "Info.plist" or x.endswith("（嵌套代码 cdhash 不符）") for x in c["mismatched"])
            (V["reasons_suspect"] if plist_hit else V["other_changes"]).append(
                "%s 的 CodeResources 中有 %d 个文件哈希不符（如 %s）→ 签名后被修改"
                % (c["bundle"], len(c["mismatched"]), "、".join(ex))
            )
        if c.get("extra"):
            mach = [x for x in c["extra"] if x.endswith("（Mach-O）")]
            if mach:
                V["other_changes"].append("%s 有签名清单外的新增二进制：%s" % (c["bundle"], "、".join(mach[:5])))
            else:
                V["notes"].append("%s 有 %d 个签名清单外的文件（如 %s）" % (c["bundle"], len(c["extra"]), "、".join(c["extra"][:3])))
        if c.get("missing"):
            V["notes"].append("%s 有 %d 个签名清单中的文件缺失（如 %s）" % (c["bundle"], len(c["missing"]), "、".join(c["missing"][:3])))
    for m in R["markers"]:
        if "注入" in m or "越狱" in m:
            V["other_changes"].append(m)
        else:
            V["notes"].append(m)
    # 依赖冲突 + 签名显示二进制头部在签名后被改 → 可以确定是改了 minos
    for (b, s_) in dep_conflicts:
        sg = s_["signature"]
        if sg.get("load_command_page_bad"):
            V["reasons_yes"].append(
                "%s [%s] 的 load commands 所在页在签名后被改动，且改动后的 minos 低于其强链接 API 的要求 → 二进制 minos 被改低"
                % (b["path"], s_["arch"])
            )
    if dep_conflicts:
        intact = V["signed"] and not sig.get("adhoc") and not sig.get("page_mismatch") and sig.get("info_plist_ok") is not False
        if intact:
            V["notes"].append("存在依赖冲突，但主程序带有完整的证书签名、签名后未被改动，更可能是开发者自己链接了高部署目标的静态库，而不是工具改了版本（见上方兼容性警告）")
        else:
            V["reasons_suspect"].append("二进制 minos 低于其强链接 API 的要求，且包没有可信的完整签名 → 疑似 minos 被工具改低（见兼容性警告）")
    if V["reasons_yes"]:
        V["tampered"] = "是"
    elif V["reasons_suspect"]:
        V["tampered"] = "疑似"
    else:
        V["tampered"] = "否"
    if V["tampered"] == "否" and V["signed"] and not (sig or {}).get("adhoc"):
        V["notes"].append("签名完整只说明签名之后没被改；若工具改完又重新签名，只能靠版本一致性和依赖推断来发现")
    top = sorted(tops.values(), key=lambda h: (tuple(-x for x in vparse(h["version"])), h["name"]))
    V["top"] = top[:15]
    return V


# ---------------------------------------------------------------------------
# 输出与终端高亮
# ---------------------------------------------------------------------------
def _enable_win_vt():
    if os.name != "nt":
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not k32.GetConsoleMode(h, ctypes.byref(mode)):
            return False
        if mode.value & 0x0004:
            return True
        return bool(k32.SetConsoleMode(h, mode.value | 0x0004))
    except Exception:
        return False


def _colorize(text, code, enabled):
    return ("\033[%sm%s\033[0m" % (code, text)) if enabled else text


def fmt_report(R, color=False):
    L = []
    a = R["app"]
    V = R["verdict"]
    c = lambda s, code: _colorize(s, code, color)
    L.append(c("=" * 64, "90"))
    L.append("文件: %s  (%.1f MB)" % (c(R["file"], "1;36"), R["size"] / 1048576.0))
    L.append("应用: %s  包名: %s  版本: %s (%s)" % (a["name"], a["bundle_id"], a["version"], a["build"]))
    fam = {1: "iPhone", 2: "iPad", 3: "Apple TV", 4: "Apple Watch", 6: "Mac Catalyst", 7: "Vision"}
    L.append("设备: %s   SDK: %s   Xcode: %s" % (
        "/".join(fam.get(x, str(x)) for x in a["UIDeviceFamily"]) or "未声明",
        a["DTSDKName"], fmt_xcode(a["DTXcode"]),
    ))
    caps_str = fmt_capabilities(a.get("UIRequiredDeviceCapabilities"))
    if caps_str:
        L.append("硬件要求 (UIRequiredDeviceCapabilities): %s" % caps_str)
    L.append(c("-" * 64, "90"))
    L.append("声明最低版本   (Info.plist MinimumOSVersion): %s" % (V["declared"] or "未声明"))
    if a.get("LSMinimumSystemVersion"):
        L.append("  LSMinimumSystemVersion: %s" % a["LSMinimumSystemVersion"])
    bin_src = V.get("binary_source")
    bin_src_note = ("  [由 %s 决定]" % bin_src) if (bin_src and bin_src != a.get("executable")) else ""
    L.append("二进制最低版本 (LC_BUILD_VERSION minos)     : %s%s" % (V["binary"] or "未知", bin_src_note))
    dep_src = V.get("dependency_source")
    dep_src_note = ("  [由 %s 决定]" % dep_src) if (dep_src and dep_src != a.get("executable")) else ""
    dep_txt = (V["dependency"] + "+") if V["dependency"] else "无可推算的高版本依赖"
    L.append("依赖推算最低版本 (已收录强链接接口下限)      : %s%s" % (dep_txt, dep_src_note if V["dependency"] else ""))
    t_code = {"是": "1;31", "疑似": "1;33", "否": "1;32"}.get(V["tampered"], "1")
    L.append("是否被修改过版本限制: %s" % c(V["tampered"], t_code))
    tc = V.get("target_compat")
    if tc:
        tc_code = {"compatible": "1;32", "plist_only": "1;33", "binary_higher": "1;33", "incompatible": "1;31"}.get(tc["status"], "1")
        L.append("目标系统检查 (系统 %s): %s" % (tc["target"], c(tc["label"], tc_code)))
        if tc.get("detail"):
            L.append("  %s" % tc["detail"])
    for r in V["reasons_yes"]:
        L.append("  " + c("[是] ", "1;31") + r)
    for r in V["reasons_suspect"]:
        L.append("  " + c("[疑似] ", "1;33") + r)
    for r in V["compat_warnings"]:
        L.append("  " + c("[兼容性警告] ", "33") + r)
    for r in V["other_changes"]:
        L.append("  " + c("[其他改动] ", "35") + r)
    if V["top"]:
        L.append(c("-" * 64, "90"))
        L.append("已收录的主要强链接依赖（弱链接不计）:")
        for h in V["top"][:10]:
            L.append("  %-7s %s  [%s]" % (h["version"] + "+", h["name"], h["binary"]))
    L.append(c("-" * 64, "90"))
    L.append("签名信息:")
    main = next((b for b in R["binaries"] if b["is_main"]), None)
    if main:
        for s in main["slices"]:
            sg = s["signature"]
            if not sg.get("present"):
                L.append("  [%s] 未签名" % s["arch"])
                continue
            t = "ad-hoc（无证书）" if sg.get("adhoc") else "证书签名"
            L.append("  [%s] %s  Identifier=%s  TeamID=%s" % (s["arch"], t, sg.get("identifier"), sg.get("team_id") or "无"))
            if sg.get("signer_names"):
                L.append("        签名证书: %s" % "; ".join(sg["signer_names"]))
            L.append("        代码页哈希: 校验 %d 页，不符 %d 页；Info.plist 哈希: %s；CodeResources 哈希: %s" % (
                sg.get("pages_checked", 0), sg.get("page_mismatch", 0),
                {True: "一致", False: "不符", None: "未记录"}[sg.get("info_plist_ok")],
                {True: "一致", False: "不符", None: "未记录"}[sg.get("resources_ok")],
            ))
    p = R["provisioning"]
    if p:
        L.append("  描述文件: %s  团队: %s (%s)  类型: %s  到期: %s%s" % (
            p["name"], p["team_name"], p["team_id"], p["type"],
            p["expiration_date"], "  设备数: %d" % p["device_count"] if p["device_count"] else "",
        ))
    else:
        L.append("  无 embedded.mobileprovision")
    for c_res in R["code_resources"]:
        if c_res.get("error"):
            L.append("  %s: %s" % (c_res["bundle"], c_res["error"]))
            continue
        L.append("  CodeResources[%s]: 校验 %d 个文件，不符 %d，缺失 %d，清单外 %d%s" % (
            c_res["bundle"], c_res["checked"], len(c_res["mismatched"]), len(c_res["missing"]), len(c_res["extra"]),
            "" if c_res["verified"] else "（未校验资源哈希）",
        ))
    L.append(c("-" * 64, "90"))
    L.append("二进制明细:")
    role_tags = {"main": "主程序", "strong": "必载库", "weak": "弱加载", "unreferenced": "未直接引用"}
    for b in R["binaries"]:
        if b["scope"] == "app":
            tag = role_tags.get(b.get("load_role"), "主程序" if b["is_main"] else "随主程序")
        else:
            tag = "扩展:" + b["scope"]
        for s in b["slices"]:
            L.append("  %s [%s] (%s) %s minos=%s sdk=%s  依赖推算=%s  强/弱导入=%d/%d%s" % (
                b["path"], s["arch"], tag, fmt_platform(s["platform"]), s["minos"], s["sdk"], s["dep_floor"] or "-",
                s["strong_imports"], s["weak_imports"], "  [FairPlay 加密]" if s["encrypted"] else "",
            ))
            for e in s["errors"]:
                L.append("      ! " + e)
    if V["notes"]:
        L.append(c("-" * 64, "90"))
        L.append("备注:")
        for n in V["notes"]:
            L.append("  * " + n)
    for w in R["warnings"]:
        L.append("  ! " + w)
    return "\n".join(L)


def _disp_width(s):
    w = 0
    for ch in s:
        w += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return w


def _pad_cell(s, width):
    s = str(s)
    cur = _disp_width(s)
    if cur > width:
        out = []
        acc = 0
        for ch in s:
            cw = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
            if acc + cw > max(1, width - 1):
                break
            out.append(ch)
            acc += cw
        return "".join(out) + "…" + " " * max(0, width - acc - 1)
    return s + " " * (width - cur)


def fmt_summary_table(results, target_ver=None, color=False):
    c = lambda s, code: _colorize(s, code, color)
    has_tc = bool(target_ver)
    headers = [("应用 / 文件", 26), ("声明", 7), ("二进制", 7), ("已知依赖", 8), ("改限制", 6)]
    if has_tc:
        headers.append(("系统 " + str(target_ver), 16))
    line_w = sum(w for _, w in headers) + (len(headers) - 1) * 2
    L = [
        c("=" * line_w, "90"),
        c("批量检测汇总（共 %d 个 iPA）" % len(results), "1;36"),
        c("-" * line_w, "90"),
        "  ".join(_pad_cell(h, w) for h, w in headers),
        c("-" * line_w, "90"),
    ]
    for item in results:
        if "error" in item:
            row = [
                _pad_cell(item["file"], 26), _pad_cell("-", 7), _pad_cell("-", 7),
                _pad_cell("失败", 8), _pad_cell("-", 6),
            ]
            if has_tc:
                row.append(_pad_cell(item["error"], 16))
            L.append("  ".join(row))
            continue
        V = item["verdict"]
        title = item["app"]["name"] or item["file"]
        t_raw = V["tampered"]
        t_cell = _pad_cell(t_raw, 6)
        if color:
            t_cell = c(t_cell, {"是": "1;31", "疑似": "1;33", "否": "1;32"}.get(t_raw, "1"))
        row = [
            _pad_cell(title, 26),
            _pad_cell(V["declared"] or "-", 7),
            _pad_cell(V["binary"] or "-", 7),
            _pad_cell((V["dependency"] + "+") if V["dependency"] else "-", 8),
            t_cell,
        ]
        if has_tc:
            tc = V.get("target_compat") or {}
            st = tc.get("status")
            short_lbl = {
                "compatible": "支持",
                "plist_only": "改plist可试",
                "binary_higher": "低于编译版本",
                "incompatible": "不支持(闪退)",
            }.get(st, "未知")
            cell = _pad_cell(short_lbl, 16)
            if color:
                cell = c(cell, {"compatible": "1;32", "plist_only": "1;33", "binary_higher": "1;33", "incompatible": "1;31"}.get(st, "0"))
            row.append(cell)
        L.append("  ".join(row))
    L.append(c("=" * line_w, "90"))
    return "\n".join(L)


def strip_private(o):
    if isinstance(o, dict):
        return {k: strip_private(v) for k, v in o.items() if not k.startswith("_")}
    if isinstance(o, list):
        return [strip_private(x) for x in o]
    if isinstance(o, bytes):
        return o.hex()
    return o


def collect_ipa_paths(raw_paths):
    """展开传入的文件与目录，目录会递归查找所有 .ipa 文件。"""
    out = []
    seen = set()
    for p in raw_paths:
        if os.path.isdir(p):
            found = []
            for root, dirs, fnames in os.walk(p):
                dirs.sort()
                for fn in sorted(fnames):
                    if fn.lower().endswith(".ipa"):
                        found.append(os.path.join(root, fn))
            for fp in found:
                norm = os.path.normcase(os.path.abspath(fp))
                if norm not in seen:
                    seen.add(norm)
                    out.append(fp)
        else:
            norm = os.path.normcase(os.path.abspath(p))
            if norm not in seen:
                seen.add(norm)
                out.append(p)
    return out


def pick_ipa_files_windows():
    """使用 Windows 原生文件选择对话框多选 .ipa 文件（纯 ctypes，无需 tkinter）。"""
    if os.name != "nt":
        return []
    import ctypes
    from ctypes import wintypes

    class OPENFILENAMEW(ctypes.Structure):
        _fields_ = [
            ("lStructSize", wintypes.DWORD),
            ("hwndOwner", wintypes.HWND),
            ("hInstance", wintypes.HINSTANCE),
            ("lpstrFilter", wintypes.LPCWSTR),
            ("lpstrCustomFilter", wintypes.LPWSTR),
            ("nMaxCustFilter", wintypes.DWORD),
            ("nFilterIndex", wintypes.DWORD),
            ("lpstrFile", wintypes.LPWSTR),
            ("nMaxFile", wintypes.DWORD),
            ("lpstrFileTitle", wintypes.LPWSTR),
            ("nMaxFileTitle", wintypes.DWORD),
            ("lpstrInitialDir", wintypes.LPCWSTR),
            ("lpstrTitle", wintypes.LPCWSTR),
            ("Flags", wintypes.DWORD),
            ("nFileOffset", wintypes.WORD),
            ("nFileExtension", wintypes.WORD),
            ("lpstrDefExt", wintypes.LPCWSTR),
            ("lCustData", wintypes.LPARAM),
            ("lpfnHook", wintypes.LPVOID),
            ("lpTemplateName", wintypes.LPCWSTR),
            ("pvReserved", wintypes.LPVOID),
            ("dwReserved", wintypes.DWORD),
            ("FlagsEx", wintypes.DWORD),
        ]

    buf_size = 65536
    buf = ctypes.create_unicode_buffer(buf_size)
    ofn = OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(OPENFILENAMEW)
    ofn.lpstrFilter = "iPA 安装包 (*.ipa)\0*.ipa\0所有文件 (*.*)\0*.*\0\0"
    ofn.nFilterIndex = 1
    ofn.lpstrFile = ctypes.cast(buf, wintypes.LPWSTR)
    ofn.nMaxFile = buf_size
    ofn.lpstrTitle = "选择要检测的 iPA 文件（可按 Ctrl/Shift 多选）"
    # OFN_EXPLORER | OFN_ALLOWMULTISELECT | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR
    ofn.Flags = 0x00080000 | 0x00000200 | 0x00001000 | 0x00000008

    if not ctypes.windll.comdlg32.GetOpenFileNameW(ctypes.byref(ofn)):
        return []
    raw = ctypes.wstring_at(buf, buf_size)
    parts = raw.split("\0")
    if not parts or not parts[0]:
        return []
    if len(parts) == 1 or not parts[1]:
        return [parts[0]]
    folder = parts[0]
    files = []
    for name in parts[1:]:
        if not name:
            break
        files.append(os.path.join(folder, name))
    return files


def main(argv):
    as_json = False
    verify = True
    no_color = False
    use_dialog = False
    dump_tables = False
    target_ver = None
    raw_paths = []

    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--json":
            as_json = True
        elif a == "--no-hash":
            verify = False
        elif a == "--no-color":
            no_color = True
        elif a == "--dialog":
            use_dialog = True
        elif a == "--dump-tables":
            dump_tables = True
        elif a == "--target" and i + 1 < len(argv):
            target_ver = argv[i + 1]
            i += 1
        elif a.startswith("--target="):
            target_ver = a.split("=", 1)[1]
        elif a in ("-h", "--help"):
            print(__doc__)
            return 0
        elif a.startswith("--"):
            print("未知参数: %s" % a, file=sys.stderr)
            return 2
        else:
            raw_paths.append(a)
        i += 1

    if dump_tables:
        print(json.dumps(export_tables(), ensure_ascii=False))
        return 0

    if not raw_paths and (use_dialog or (os.name == "nt" and not as_json)):
        picked = pick_ipa_files_windows()
        if not picked:
            if not use_dialog:
                print("未选择文件。")
            return 0
        raw_paths = picked

    if not raw_paths:
        print(__doc__)
        return 2

    paths = collect_ipa_paths(raw_paths)
    if not paths:
        msg = "指定的路径中没有找到任何 .ipa 文件。"
        if as_json:
            print(json.dumps({"error": msg}, ensure_ascii=False))
        else:
            print(msg)
        return 1

    use_color = (not as_json) and (not no_color) and sys.stdout.isatty() and _enable_win_vt()
    rc = 0
    out = []
    for p in paths:
        try:
            R = analyze_ipa(p, verify_hashes=verify, target_version=target_ver)
            out.append(R)
            if not as_json:
                print(fmt_report(R, color=use_color))
                print()
        except Exception as e:
            rc = 1
            err_obj = {"file": os.path.basename(p), "error": str(e)}
            out.append(err_obj)
            if not as_json:
                print(_colorize("文件 %s 分析失败: %s" % (p, e), "1;31", use_color))
                print()
    if as_json:
        cleaned = strip_private(out if len(out) > 1 else out[0])
        print(json.dumps(cleaned, ensure_ascii=False, indent=1))
    elif len(out) > 1:
        print(fmt_summary_table(out, target_ver=target_ver, color=use_color))
    return rc


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    code = main(sys.argv[1:])
    # Windows 双击/拖放运行时暂停，避免窗口一闪而过
    if os.name == "nt" and not os.environ.get("PROMPT") and "--json" not in sys.argv and "--dump-tables" not in sys.argv:
        try:
            input("\n按回车键退出...")
        except Exception:
            pass
    sys.exit(code)
