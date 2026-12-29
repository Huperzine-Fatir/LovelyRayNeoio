package com.rayneo.customai;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Log;

import com.rayneo.airuntime.controller.RayNeoServerConfig;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Full-history cloud exporter for RayNeo All-Day Lifelog (全天智记).
 *
 * Captures live auth headers & API host synced from Flutter via:
 * - MOD-12: voice_assistant_set_server_headers MethodChannel hook
 * - Supplemental hooks on RayNeoServerConfig (MOD-03A / MOD-04A / MOD-08G)
 *
 * Signs requests with RayNeo's domestic TCL1-HMAC-SHA256 algorithm and exports:
 * - Calendar index (/lifelog/api/v1/calendar)
 * - Daily timeline events (/lifelog/api/v3/events with v2 fallback)
 * - Full event summaries & speaker-labeled transcripts (/lifelog/api/v2/events/{id}/full)
 * - Daily AI journal summaries (/lifelog/api/v1/journal/detail)
 * - Xiaolei diaries (/lifelog/api/v1/diary/list)
 *
 * Outputs Obsidian/Notion-ready Markdown + per-day ZIP archive + raw JSON backup
 * to public Download/RayNeo_Lifelog/ (Scoped Storage MediaStore on Android 10+).
 */
public final class LifelogCloudExporter {

    private static final String TAG = "RayNeoLifelogExport";
    private static final String PREFS_NAME = "rayneo_lifelog_auth_cache";
    private static final String KEY_HEADERS_JSON = "headers_json";
    private static final String KEY_BASE_URL = "base_url";
    private static final String KEY_APP_ID = "custom_app_id";
    private static final String KEY_APP_KEY = "custom_app_key";
    private static final String KEY_SYNCED_AT = "synced_at_ms";
    private static final String KEY_SOURCE = "source";
    private static final String KEY_MANUAL_BASE_URL = "manual_base_url";
    private static final String KEY_MANUAL_TOKEN = "manual_token";

    public static final String DEFAULT_BASE_URL = "https://xr-api-p.rayneo.cn";

    // Domestic .rayneo.cn TCL1-HMAC-SHA256 signing pairs (from RayNeo 1.1.5 ApiSignInterceptor)
    public static final String PROD_APP_ID = "bf16c55936bb4d439c2d7a914a806559";
    public static final String PROD_APP_SECRET = "UGuW3frdyM@Ah*oRLSa^3f8C&H47dQ5~";
    public static final String NONPROD_APP_ID = "d1d9fe515085476bbe0e60a6fa2b0917";
    public static final String NONPROD_APP_SECRET = "^K4Y4cZ#gWn2*uKfvVUBp23aDZ%?QhpK";

    private static final int CONNECT_TIMEOUT_MS = 15000;
    private static final int READ_TIMEOUT_MS = 30000;
    private static final int HISTORY_START_YEAR = 2024;

    private static final Pattern HTML_BR_P = Pattern.compile("(?i)<\\s*(?:br|/p|/div|/li|/h[1-6])\\s*/?>");
    private static final Pattern HTML_TAG = Pattern.compile("<[^>]+>");
    private static final Pattern MULTI_BLANK = Pattern.compile("\n{3,}");

    private static final Object AUTH_LOCK = new Object();
    private static final LinkedHashMap<String, String> cachedHeaders = new LinkedHashMap<>();
    private static String cachedBaseUrl = DEFAULT_BASE_URL;
    private static String cachedCustomAppId = "";
    private static String cachedCustomAppKey = "";
    private static long cachedSyncedAtMs = 0L;
    private static String cachedSource = "";
    private static String manualBaseUrl = "";
    private static String manualToken = "";
    private static boolean loadedFromPrefs = false;

    private LifelogCloudExporter() {}

    // ==================== Data Models ====================

    public static final class AuthSnapshot {
        public final Map<String, String> headers;
        public final String baseUrl;
        public final String customAppId;
        public final String customAppKey;
        public final long syncedAtMs;
        public final String source;
        public final boolean usingManualOverride;

        public AuthSnapshot(
                Map<String, String> headers,
                String baseUrl,
                String customAppId,
                String customAppKey,
                long syncedAtMs,
                String source,
                boolean usingManualOverride
        ) {
            this.headers = headers;
            this.baseUrl = normalizeBaseUrl(baseUrl);
            this.customAppId = safeTrim(customAppId);
            this.customAppKey = safeTrim(customAppKey);
            this.syncedAtMs = syncedAtMs;
            this.source = safeTrim(source);
            this.usingManualOverride = usingManualOverride;
        }

        public String getAccessToken() {
            return findHeaderIgnoreCase(headers, "xtcl-access-token");
        }

        public boolean hasAccessToken() {
            return !getAccessToken().isEmpty();
        }

        public String getTimezone() {
            String tz = findHeaderIgnoreCase(headers, "time-zone");
            if (tz.isEmpty()) tz = findHeaderIgnoreCase(headers, "timezone");
            if (tz.isEmpty()) tz = TimeZone.getDefault().getID();
            return tz.isEmpty() ? "Asia/Shanghai" : tz;
        }
    }

    public static final class SigningPair {
        public final String appId;
        public final String appSecret;

        public SigningPair(String appId, String appSecret) {
            this.appId = appId;
            this.appSecret = appSecret;
        }
    }

    public static final class CalendarDayInfo {
        public final String date;
        public boolean hasLog;
        public boolean hasSummary;

        public CalendarDayInfo(String date, boolean hasLog, boolean hasSummary) {
            this.date = date;
            this.hasLog = hasLog;
            this.hasSummary = hasSummary;
        }
    }

    public static final class TranscriptClip {
        public String speaker;
        public String speakerType;
        public String startTime;
        public String endTime;
        public String content;
        public String translateContent;
    }

    public static final class EventRecord {
        public String eventId = "";
        public String title = "";
        public String category = "";
        public String startTime = "";
        public String endTime = "";
        public String duration = "";
        public String location = "";
        public String route = "";
        public String participants = "";
        public String emotion = "";
        public String summary = "";
        public String outline = "";
        public final List<TranscriptClip> clips = new ArrayList<>();
        public Map<String, Object> rawListItem;
        public Map<String, Object> rawFullData;
    }

    public static final class JournalSection {
        public String title = "";
        public final List<String> blocks = new ArrayList<>();
    }

    public static final class JournalRecord {
        public String date = "";
        public String id = "";
        public String title = "";
        public String generatedAt = "";
        public final List<JournalSection> sections = new ArrayList<>();
        public Map<String, Object> rawData;

        public boolean hasContent() {
            for (JournalSection s : sections) {
                if (!s.blocks.isEmpty()) return true;
            }
            return false;
        }
    }

    public static final class DiaryRecord {
        public String diaryId = "";
        public String date = "";
        public String title = "";
        public String summary = "";
        public String content = "";
        public String generatedAt = "";
        public Map<String, Object> rawData;
    }

    public static final class DayBundle {
        public final String date;
        public JournalRecord journal;
        public final List<DiaryRecord> diaries = new ArrayList<>();
        public final List<EventRecord> events = new ArrayList<>();
        public final List<String> errors = new ArrayList<>();

        public DayBundle(String date) {
            this.date = date;
        }

        public boolean hasAnyData() {
            return (journal != null && journal.hasContent()) || !diaries.isEmpty() || !events.isEmpty();
        }
    }

    public static final class ExportOptions {
        public String startDate = "";   // YYYY-MM-DD (inclusive)
        public String endDate = "";     // YYYY-MM-DD (inclusive)
        public boolean allHistory = false;
        public boolean includeEvents = true;
        public boolean includeDailyJournal = true;
        public boolean includeDiaries = true;
        public boolean includeRawJson = true;
        public boolean exportZipBundle = true;
        public String timezoneOverride = "";
    }

    public static final class ProbeResult {
        public boolean ok;
        public String message = "";
        public int totalRecordDays;
        public String earliestDate = "";
        public String latestDate = "";
        public final List<String> recordDates = new ArrayList<>();
    }

    public static final class ExportResult {
        public boolean ok;
        public boolean cancelled;
        public String errorMessage = "";
        public int scannedDays;
        public int exportedDays;
        public int totalEvents;
        public int totalClips;
        public int totalJournals;
        public int totalDiaries;
        public int errorCount;
        public String mergedMarkdown = "";
        public String mdDisplayPath = "";
        public String zipDisplayPath = "";
        public Uri shareUri;
        public String shareMimeType = "text/markdown";
        public File localMirrorFile;
        public final List<String> warnings = new ArrayList<>();
    }

    public interface ProgressListener {
        void onProgress(int percent, String stage, String detailLog);
    }

    public static final class ApiResponse {
        public final int httpCode;
        public final String rawBody;
        public final Object data;
        public final int apiCode;
        public final String apiMessage;
        public final boolean ok;

        public ApiResponse(int httpCode, String rawBody, Object data, int apiCode, String apiMessage, boolean ok) {
            this.httpCode = httpCode;
            this.rawBody = rawBody;
            this.data = data;
            this.apiCode = apiCode;
            this.apiMessage = apiMessage;
            this.ok = ok;
        }
    }

    // ==================== Credential Capture & Persistence ====================

    public static void onServerHeadersSync(Context ctx, Object headersObj, Object customUrlObj) {
        try {
            Map<String, String> incoming = extractStringMap(headersObj);
            String incomingUrl = (customUrlObj instanceof String) ? safeTrim((String) customUrlObj) : "";
            if (incoming.isEmpty() && incomingUrl.isEmpty()) {
                return;
            }
            updateCachedAuth(ctx, incoming, incomingUrl, "", "", "MethodChannel");
        } catch (Throwable t) {
            Log.w(TAG, "onServerHeadersSync failed: " + t.getMessage());
        }
    }

    public static void captureFromServerConfig(Context ctx, RayNeoServerConfig serverCfg) {
        if (serverCfg == null) return;
        try {
            Map<String, String> incoming = extractStringMap(serverCfg.getHeaders());
            String url = safeTrim(serverCfg.getCustomUrl());
            String appId = safeTrim(serverCfg.getCustomAppId());
            String appKey = safeTrim(serverCfg.getCustomAppKey());
            if (incoming.isEmpty() && url.isEmpty() && appId.isEmpty()) {
                return;
            }
            updateCachedAuth(ctx, incoming, url, appId, appKey, "ServerConfig");
        } catch (Throwable t) {
            Log.w(TAG, "captureFromServerConfig failed: " + t.getMessage());
        }
    }

    public static void setManualOverride(Context ctx, String baseUrl, String accessToken) {
        synchronized (AUTH_LOCK) {
            ensureLoadedLocked(ctx);
            manualBaseUrl = safeTrim(baseUrl);
            manualToken = safeTrim(accessToken);
            if (ctx != null) {
                try {
                    SharedPreferences sp = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
                    sp.edit()
                            .putString(KEY_MANUAL_BASE_URL, manualBaseUrl)
                            .putString(KEY_MANUAL_TOKEN, manualToken)
                            .apply();
                } catch (Throwable ignored) {}
            }
        }
    }

    public static String getManualBaseUrl(Context ctx) {
        synchronized (AUTH_LOCK) {
            ensureLoadedLocked(ctx);
            return manualBaseUrl;
        }
    }

    public static String getManualToken(Context ctx) {
        synchronized (AUTH_LOCK) {
            ensureLoadedLocked(ctx);
            return manualToken;
        }
    }

    public static AuthSnapshot getAuthSnapshot(Context ctx) {
        synchronized (AUTH_LOCK) {
            ensureLoadedLocked(ctx);
            LinkedHashMap<String, String> merged = new LinkedHashMap<>(cachedHeaders);
            String baseUrl = cachedBaseUrl.isEmpty() ? DEFAULT_BASE_URL : cachedBaseUrl;
            boolean manual = false;
            if (!manualBaseUrl.isEmpty()) {
                baseUrl = normalizeBaseUrl(manualBaseUrl);
                manual = true;
            }
            if (!manualToken.isEmpty()) {
                removeHeaderIgnoreCase(merged, "xtcl-access-token");
                merged.put("xtcl-access-token", manualToken);
                manual = true;
            }
            return new AuthSnapshot(
                    merged,
                    baseUrl,
                    cachedCustomAppId,
                    cachedCustomAppKey,
                    cachedSyncedAtMs,
                    manual ? "Manual" : cachedSource,
                    manual
            );
        }
    }

    public static String getAuthStatusSummary(Context ctx) {
        AuthSnapshot snap = getAuthSnapshot(ctx);
        String token = snap.getAccessToken();
        if (token.isEmpty()) {
            return "⏳ 尚未捕获雷鸟登录态（Token 为空）\n"
                    + "• 请先在 App 内打开一次「智记」页面或重启一次 App，系统会自动同步登录凭证\n"
                    + "• 当前接口地址：" + snap.baseUrl;
        }
        String timeText = snap.syncedAtMs > 0
                ? formatDateTime(snap.syncedAtMs)
                : (snap.usingManualOverride ? "手动指定" : "缓存恢复");
        String srcLabel = snap.usingManualOverride
                ? "手动覆盖"
                : (snap.source.isEmpty() ? "自动同步" : "自动捕获 (" + snap.source + ")");
        return "✅ 已就绪 · " + srcLabel + "\n"
                + "• Token：" + maskToken(token) + "  |  Headers：" + snap.headers.size() + " 项\n"
                + "• 接口地址：" + snap.baseUrl + "  |  时区：" + snap.getTimezone() + "\n"
                + "• 最近同步：" + timeText;
    }

    private static void updateCachedAuth(
            Context ctx,
            Map<String, String> incomingHeaders,
            String incomingUrl,
            String appId,
            String appKey,
            String source
    ) {
        synchronized (AUTH_LOCK) {
            ensureLoadedLocked(ctx);
            if (incomingHeaders != null && !incomingHeaders.isEmpty()) {
                String newToken = findHeaderIgnoreCase(incomingHeaders, "xtcl-access-token");
                if (!newToken.isEmpty()) {
                    cachedHeaders.clear();
                    cachedHeaders.putAll(incomingHeaders);
                } else {
                    for (Map.Entry<String, String> e : incomingHeaders.entrySet()) {
                        removeHeaderIgnoreCase(cachedHeaders, e.getKey());
                        cachedHeaders.put(e.getKey(), e.getValue());
                    }
                }
            }
            if (incomingUrl != null && (incomingUrl.startsWith("http://") || incomingUrl.startsWith("https://"))) {
                cachedBaseUrl = normalizeBaseUrl(incomingUrl);
            }
            if (appId != null && !appId.isEmpty()) cachedCustomAppId = appId;
            if (appKey != null && !appKey.isEmpty()) cachedCustomAppKey = appKey;
            cachedSyncedAtMs = System.currentTimeMillis();
            cachedSource = source;

            if (ctx != null) {
                try {
                    SharedPreferences sp = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
                    sp.edit()
                            .putString(KEY_HEADERS_JSON, JsonMini.stringify(cachedHeaders))
                            .putString(KEY_BASE_URL, cachedBaseUrl)
                            .putString(KEY_APP_ID, cachedCustomAppId)
                            .putString(KEY_APP_KEY, cachedCustomAppKey)
                            .putLong(KEY_SYNCED_AT, cachedSyncedAtMs)
                            .putString(KEY_SOURCE, cachedSource)
                            .apply();
                } catch (Throwable ignored) {}
            }
        }
    }

    private static void ensureLoadedLocked(Context ctx) {
        if (loadedFromPrefs || ctx == null) return;
        loadedFromPrefs = true;
        try {
            SharedPreferences sp = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            String hdrJson = sp.getString(KEY_HEADERS_JSON, "");
            if (hdrJson != null && !hdrJson.isEmpty()) {
                Map<String, Object> parsed = JsonMini.parseObject(hdrJson);
                for (Map.Entry<String, Object> e : parsed.entrySet()) {
                    if (e.getKey() != null && e.getValue() instanceof String) {
                        cachedHeaders.put(e.getKey(), (String) e.getValue());
                    }
                }
            }
            String u = sp.getString(KEY_BASE_URL, DEFAULT_BASE_URL);
            if (u != null && !u.trim().isEmpty()) {
                cachedBaseUrl = normalizeBaseUrl(u);
            }
            cachedCustomAppId = safeTrim(sp.getString(KEY_APP_ID, ""));
            cachedCustomAppKey = safeTrim(sp.getString(KEY_APP_KEY, ""));
            cachedSyncedAtMs = sp.getLong(KEY_SYNCED_AT, 0L);
            cachedSource = safeTrim(sp.getString(KEY_SOURCE, ""));
            manualBaseUrl = safeTrim(sp.getString(KEY_MANUAL_BASE_URL, ""));
            manualToken = safeTrim(sp.getString(KEY_MANUAL_TOKEN, ""));
        } catch (Throwable ignored) {}
    }

    // ==================== TCL1-HMAC-SHA256 Signing ====================

    public static SigningPair resolveSigningPair(AuthSnapshot auth) {
        if (auth != null && !auth.customAppId.isEmpty() && !auth.customAppKey.isEmpty()) {
            return new SigningPair(auth.customAppId, auth.customAppKey);
        }
        String hdrApp = auth != null ? findHeaderIgnoreCase(auth.headers, "xtcl-app") : "";
        if (NONPROD_APP_ID.equalsIgnoreCase(hdrApp)) {
            return new SigningPair(NONPROD_APP_ID, NONPROD_APP_SECRET);
        }
        if (PROD_APP_ID.equalsIgnoreCase(hdrApp)) {
            return new SigningPair(PROD_APP_ID, PROD_APP_SECRET);
        }
        String base = auth != null ? auth.baseUrl.toLowerCase(Locale.US) : "";
        if (base.contains("xr-api-d.") || base.contains("xr-api-t.") || base.contains("xr-api-pre.")) {
            return new SigningPair(NONPROD_APP_ID, NONPROD_APP_SECRET);
        }
        return new SigningPair(PROD_APP_ID, PROD_APP_SECRET);
    }

    /**
     * Exact domestic RayNeo TCL1-HMAC-SHA256 signature algorithm (verified against
     * RayNeo 1.1.5+ ApiSignInterceptor and official RayNeo web gateway).
     *
     * canonicalHeaders = "xtcl-nonce:" + nonce + ";xtcl-timestamp:" + timestampSec + ";"
     * canonicalRequest = METHOD + "\n" + canonicalUri + "\n" + canonicalQuery + "\n" + canonicalHeaders + "\n" + base64(sha256(body))
     * stringToSign     = "TCL1-HMAC-SHA256\n" + timestampSec + "\n" + base64(sha256(canonicalRequest))
     * signature        = base64(hmacSha256(appSecret, stringToSign))
     */
    public static Map<String, String> signDomesticTcl1(
            String method,
            String canonicalUri,
            String canonicalQuery,
            byte[] bodyBytes,
            String appId,
            String appSecret,
            String nonce,
            String timestampSec
    ) throws Exception {
        String methodUpper = (method == null ? "GET" : method.trim().toUpperCase(Locale.US));
        String uri = (canonicalUri == null || canonicalUri.isEmpty()) ? "/" : canonicalUri;
        String query = (canonicalQuery == null) ? "" : canonicalQuery;
        String payloadHash = sha256Base64(bodyBytes == null ? new byte[0] : bodyBytes);

        String canonicalHeaders = "xtcl-nonce:" + nonce + ";xtcl-timestamp:" + timestampSec + ";";
        String canonicalRequest = methodUpper + "\n"
                + uri + "\n"
                + query + "\n"
                + canonicalHeaders + "\n"
                + payloadHash;
        String canonicalHash = sha256Base64(canonicalRequest.getBytes(StandardCharsets.UTF_8));
        String stringToSign = "TCL1-HMAC-SHA256\n" + timestampSec + "\n" + canonicalHash;
        String signature = hmacSha256Base64(
                appSecret.getBytes(StandardCharsets.UTF_8),
                stringToSign.getBytes(StandardCharsets.UTF_8)
        );

        LinkedHashMap<String, String> out = new LinkedHashMap<>();
        out.put("xtcl-nonce", nonce);
        out.put("xtcl-timestamp", timestampSec);
        out.put("xtcl-app", appId);
        out.put("xtcl-authorization",
                "TCL1-HMAC-SHA256 Credential=" + appId
                        + ",SignedHeaders=xtcl-nonce;xtcl-timestamp;,Signature=" + signature);
        return out;
    }

    public static String sha256Base64(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(data);
        return base64Encode(digest);
    }

    public static String hmacSha256Base64(byte[] key, byte[] message) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] digest = mac.doFinal(message);
        return base64Encode(digest);
    }

    public static String base64Encode(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return "";
        char[] alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();
        StringBuilder sb = new StringBuilder(((bytes.length + 2) / 3) * 4);
        int i = 0;
        while (i < bytes.length) {
            int b0 = bytes[i++] & 0xFF;
            boolean has1 = i < bytes.length;
            int b1 = has1 ? (bytes[i++] & 0xFF) : 0;
            boolean has2 = i < bytes.length;
            int b2 = has2 ? (bytes[i++] & 0xFF) : 0;

            sb.append(alphabet[b0 >>> 2]);
            sb.append(alphabet[((b0 & 0x03) << 4) | (b1 >>> 4)]);
            sb.append(has1 ? alphabet[((b1 & 0x0F) << 2) | (b2 >>> 6)] : '=');
            sb.append(has2 ? alphabet[b2 & 0x3F] : '=');
        }
        return sb.toString();
    }

    // ==================== Connectivity Probe & Calendar Scan ====================

    public static ProbeResult probeConnectionAndScan(Context ctx, AtomicBoolean cancel) {
        return probeConnectionAndScan(getAuthSnapshot(ctx), cancel);
    }

    public static ProbeResult probeConnectionAndScan(AuthSnapshot auth, AtomicBoolean cancel) {
        ProbeResult res = new ProbeResult();
        if (auth == null || !auth.hasAccessToken()) {
            res.ok = false;
            res.message = "尚未捕获登录 Token，请先打开 App 内「智记」页面或重启一次 App 后再试。";
            return res;
        }
        try {
            String today = formatDateYmd(new Date());
            String start = HISTORY_START_YEAR + "-01-01";
            List<CalendarDayInfo> days = fetchCalendarDates(auth, start, today, cancel);
            res.ok = true;
            res.totalRecordDays = days.size();
            for (CalendarDayInfo d : days) {
                res.recordDates.add(d.date);
            }
            if (!days.isEmpty()) {
                res.earliestDate = days.get(0).date;
                res.latestDate = days.get(days.size() - 1).date;
                res.message = "接口连通正常！云端共发现 " + days.size() + " 天有智记/总结记录（"
                        + res.earliestDate + " ~ " + res.latestDate + "）。";
            } else {
                res.message = "接口连通正常（鉴权与签名均通过），但日历接口返回 0 天记录（若刚启用智记可稍后再试，或直接按「今日」导出测试）。";
            }
        } catch (Throwable t) {
            res.ok = false;
            res.message = "连通测试失败：" + safeMessage(t);
        }
        return res;
    }

    // ==================== Full Export Pipeline ====================

    public static ExportResult runExport(
            Context ctx,
            ExportOptions opts,
            AtomicBoolean cancel,
            ProgressListener progress
    ) {
        return runExport(ctx, getAuthSnapshot(ctx), opts, cancel, progress);
    }

    public static ExportResult runExport(
            Context ctx,
            AuthSnapshot auth,
            ExportOptions opts,
            AtomicBoolean cancel,
            ProgressListener progress
    ) {
        ExportResult result = new ExportResult();
        if (opts == null) opts = new ExportOptions();
        if (cancel == null) cancel = new AtomicBoolean(false);

        if (auth == null || !auth.hasAccessToken()) {
            result.ok = false;
            result.errorMessage = "尚未捕获到雷鸟登录凭证（xtcl-access-token）。请先打开一次 App 里的「智记」页或重启 App，再重新导出。";
            return result;
        }

        String timezone = !safeTrim(opts.timezoneOverride).isEmpty()
                ? safeTrim(opts.timezoneOverride)
                : auth.getTimezone();

        String today = formatDateYmd(new Date());
        String startDate = safeTrim(opts.startDate);
        String endDate = safeTrim(opts.endDate);
        if (opts.allHistory) {
            startDate = HISTORY_START_YEAR + "-01-01";
            endDate = today;
        } else {
            if (startDate.isEmpty()) startDate = today;
            if (endDate.isEmpty()) endDate = today;
            if (startDate.compareTo(endDate) > 0) {
                String tmp = startDate;
                startDate = endDate;
                endDate = tmp;
            }
        }

        try {
            emitProgress(progress, 2, "正在查询云端日历索引...", "范围：" + startDate + " ~ " + endDate + "（时区 " + timezone + "）");

            // 1. Discover target dates via calendar API (fallback to direct date enumeration for bounded ranges)
            LinkedHashMap<String, CalendarDayInfo> calendarMap = new LinkedHashMap<>();
            boolean calendarOk = false;
            try {
                List<CalendarDayInfo> calDays = fetchCalendarDates(auth, startDate, endDate, cancel);
                calendarOk = true;
                for (CalendarDayInfo d : calDays) {
                    calendarMap.put(d.date, d);
                }
                emitProgress(progress, 8, "日历索引拉取完成", "发现 " + calendarMap.size() + " 天存在智记或总结记录");
            } catch (Throwable t) {
                String warn = "日历索引查询异常（将改为按日期逐日尝试）：" + safeMessage(t);
                result.warnings.add(warn);
                emitProgress(progress, 8, "日历索引回退逐日扫描", warn);
            }

            if (cancel.get()) {
                result.cancelled = true;
                result.errorMessage = "已取消导出";
                return result;
            }

            // 2. Fetch Xiaolei diaries up front (paginated endpoint already returns full diary content!)
            Map<String, List<DiaryRecord>> diariesByDate = new TreeMap<>();
            if (opts.includeDiaries) {
                emitProgress(progress, 12, "正在拉取小雷日记列表...", "分页获取范围 " + startDate + " ~ " + endDate);
                try {
                    List<DiaryRecord> diaries = fetchDiaries(auth, startDate, endDate, cancel);
                    for (DiaryRecord dr : diaries) {
                        String dk = safeTrim(dr.date);
                        if (dk.isEmpty()) dk = "unknown";
                        List<DiaryRecord> list = diariesByDate.get(dk);
                        if (list == null) {
                            list = new ArrayList<>();
                            diariesByDate.put(dk, list);
                        }
                        list.add(dr);
                        if (!"unknown".equals(dk) && !calendarMap.containsKey(dk)) {
                            calendarMap.put(dk, new CalendarDayInfo(dk, false, false));
                        }
                    }
                    emitProgress(progress, 18, "小雷日记拉取完成", "共获取 " + diaries.size() + " 篇日记");
                } catch (Throwable t) {
                    String warn = "小雷日记拉取失败（不影响其他内容）：" + safeMessage(t);
                    result.warnings.add(warn);
                    emitProgress(progress, 18, "小雷日记拉取跳过", warn);
                }
            }

            if (cancel.get()) {
                result.cancelled = true;
                result.errorMessage = "已取消导出";
                return result;
            }

            // Build ordered list of dates to process
            List<String> targetDates = new ArrayList<>();
            if (calendarOk && !calendarMap.isEmpty()) {
                targetDates.addAll(calendarMap.keySet());
                Collections.sort(targetDates);
            } else if (!opts.allHistory) {
                targetDates.addAll(enumerateDates(startDate, endDate, 400));
            } else if (!calendarMap.isEmpty()) {
                targetDates.addAll(calendarMap.keySet());
                Collections.sort(targetDates);
            }

            result.scannedDays = targetDates.size();
            if (targetDates.isEmpty()) {
                result.ok = true;
                result.errorMessage = "所选日期范围内未发现云端智记记录。";
                emitProgress(progress, 100, "完成（无记录）", result.errorMessage);
                return result;
            }

            // 3. Process each date (events + full transcripts + daily journal + matched diaries)
            List<DayBundle> bundles = new ArrayList<>();
            int total = targetDates.size();
            for (int i = 0; i < total; i++) {
                if (cancel.get()) {
                    result.cancelled = true;
                    result.errorMessage = "用户已取消导出（已扫描 " + i + "/" + total + " 天）";
                    return result;
                }
                String date = targetDates.get(i);
                int pct = 20 + (int) ((i * 70.0) / Math.max(1, total));
                CalendarDayInfo calInfo = calendarMap.get(date);
                emitProgress(progress, pct, "正在导出 " + date + " (" + (i + 1) + "/" + total + ")", "");

                DayBundle bundle = new DayBundle(date);

                // Diaries for this date
                List<DiaryRecord> dayDiaries = diariesByDate.get(date);
                if (dayDiaries != null) {
                    bundle.diaries.addAll(dayDiaries);
                }

                // Daily Journal summary
                if (opts.includeDailyJournal && (calInfo == null || calInfo.hasSummary || calInfo.hasLog || !calendarOk)) {
                    try {
                        JournalRecord jr = fetchDailyJournal(auth, date, timezone);
                        if (jr != null && jr.hasContent()) {
                            bundle.journal = jr;
                        }
                    } catch (Throwable t) {
                        bundle.errors.add("每日总结获取失败: " + safeMessage(t));
                    }
                }

                // Events list + full event details (with full transcripts)
                if (opts.includeEvents && (calInfo == null || calInfo.hasLog || !calendarOk)) {
                    try {
                        List<EventRecord> dayEvents = fetchDayEvents(auth, date, timezone);
                        for (int eIdx = 0; eIdx < dayEvents.size(); eIdx++) {
                            if (cancel.get()) {
                                result.cancelled = true;
                                result.errorMessage = "用户已取消导出";
                                return result;
                            }
                            EventRecord ev = dayEvents.get(eIdx);
                            if (!ev.eventId.isEmpty()) {
                                try {
                                    EventRecord full = fetchEventFull(auth, ev.eventId, ev);
                                    dayEvents.set(eIdx, full);
                                } catch (Throwable ft) {
                                    bundle.errors.add("事件[" + ev.eventId + "]详情获取失败: " + safeMessage(ft));
                                }
                            }
                        }
                        bundle.events.addAll(dayEvents);
                    } catch (Throwable t) {
                        bundle.errors.add("事件列表获取失败: " + safeMessage(t));
                    }
                }

                if (bundle.hasAnyData() || !bundle.errors.isEmpty()) {
                    bundles.add(bundle);
                    if (bundle.hasAnyData()) result.exportedDays++;
                    result.totalEvents += bundle.events.size();
                    for (EventRecord ev : bundle.events) {
                        result.totalClips += ev.clips.size();
                    }
                    if (bundle.journal != null && bundle.journal.hasContent()) result.totalJournals++;
                    result.totalDiaries += bundle.diaries.size();
                    result.errorCount += bundle.errors.size();

                    StringBuilder line = new StringBuilder();
                    line.append(date).append("：事件 ").append(bundle.events.size());
                    int dayClips = 0;
                    for (EventRecord ev : bundle.events) dayClips += ev.clips.size();
                    if (dayClips > 0) line.append("（转写 ").append(dayClips).append(" 条）");
                    if (bundle.journal != null && bundle.journal.hasContent()) line.append(" · 日总结 ✓");
                    if (!bundle.diaries.isEmpty()) line.append(" · 日记 ").append(bundle.diaries.size());
                    if (!bundle.errors.isEmpty()) line.append(" · 警告 ").append(bundle.errors.size());
                    emitProgress(progress, pct, "正在导出 " + date + " (" + (i + 1) + "/" + total + ")", line.toString());
                }
            }

            // Include any orphan diaries whose date wasn't in targetDates
            List<DiaryRecord> orphanDiaries = diariesByDate.get("unknown");
            if (orphanDiaries != null && !orphanDiaries.isEmpty()) {
                DayBundle unknownBundle = new DayBundle("未归档日期");
                unknownBundle.diaries.addAll(orphanDiaries);
                bundles.add(unknownBundle);
                result.totalDiaries += orphanDiaries.size();
            }

            // 4. Render Markdown + optional raw JSON & ZIP bundle
            emitProgress(progress, 92, "正在生成 Markdown 与打包文件...", "共 " + result.exportedDays + " 天，" + result.totalEvents + " 条事件");

            String effectiveRangeLabel = computeRangeLabel(bundles, startDate, endDate, opts.allHistory);
            String mergedMd = buildMergedMarkdown(bundles, effectiveRangeLabel, timezone, result);
            result.mergedMarkdown = mergedMd;

            String stamp = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
            String baseFileName = "RayNeo_Lifelog_" + sanitizeFilePart(effectiveRangeLabel) + "_" + stamp;

            if (ctx != null) {
                // Save merged Markdown
                SavedFileInfo mdInfo = saveOutputBytes(
                        ctx,
                        baseFileName + ".md",
                        "text/markdown",
                        mergedMd.getBytes(StandardCharsets.UTF_8)
                );
                result.mdDisplayPath = mdInfo.displayPath;
                result.shareUri = mdInfo.shareUri;
                result.shareMimeType = "text/markdown";
                result.localMirrorFile = mdInfo.mirrorFile;

                // Save ZIP bundle (contains README.md + ALL_LIFELOG.md + days/YYYY-MM-DD.md + optional raw_data.json)
                if (opts.exportZipBundle || opts.includeRawJson) {
                    byte[] zipBytes = buildZipArchiveBytes(bundles, mergedMd, effectiveRangeLabel, timezone, opts.includeRawJson, result);
                    SavedFileInfo zipInfo = saveOutputBytes(
                            ctx,
                            baseFileName + ".zip",
                            "application/zip",
                            zipBytes
                    );
                    result.zipDisplayPath = zipInfo.displayPath;
                    // Prefer sharing the complete ZIP bundle when multi-day or raw JSON included
                    if (zipInfo.shareUri != null && (bundles.size() > 1 || opts.includeRawJson)) {
                        result.shareUri = zipInfo.shareUri;
                        result.shareMimeType = "application/zip";
                        result.localMirrorFile = zipInfo.mirrorFile;
                    }
                }
            }

            result.ok = true;
            emitProgress(progress, 100, "导出完成！",
                    "成功导出 " + result.exportedDays + " 天 · " + result.totalEvents + " 个事件 · "
                            + result.totalClips + " 条转写 · " + result.totalJournals + " 篇日总结 · "
                            + result.totalDiaries + " 篇小雷日记");
            return result;
        } catch (Throwable t) {
            result.ok = false;
            result.errorMessage = "导出失败：" + safeMessage(t);
            emitProgress(progress, 100, "导出失败", result.errorMessage);
            return result;
        }
    }

    // ==================== Cloud API Calls ====================

    public static List<CalendarDayInfo> fetchCalendarDates(
            AuthSnapshot auth, String startDate, String endDate, AtomicBoolean cancel
    ) throws Exception {
        String startYm = startDate.length() >= 7 ? startDate.substring(0, 7) : startDate;
        String endYm = endDate.length() >= 7 ? endDate.substring(0, 7) : endDate;
        List<String[]> chunks = splitYearMonthChunks(startYm, endYm, 12);

        Map<String, CalendarDayInfo> merged = new TreeMap<>();
        boolean useCompactYm = false;

        for (String[] chunk : chunks) {
            if (cancel != null && cancel.get()) break;
            String sYm = useCompactYm ? chunk[0].replace("-", "") : chunk[0];
            String eYm = useCompactYm ? chunk[1].replace("-", "") : chunk[1];

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("startYearMonth", sYm);
            body.put("endYearMonth", eYm);

            ApiResponse resp = executeSignedRequest(auth, "POST", "/lifelog/api/v1/calendar", "", JsonMini.stringify(body));
            if (!resp.ok && !useCompactYm && isParamFormatError(resp)) {
                useCompactYm = true;
                body.put("startYearMonth", chunk[0].replace("-", ""));
                body.put("endYearMonth", chunk[1].replace("-", ""));
                resp = executeSignedRequest(auth, "POST", "/lifelog/api/v1/calendar", "", JsonMini.stringify(body));
            }
            if (!resp.ok) {
                throw new IOException(formatApiError("日历接口 /lifelog/api/v1/calendar", resp));
            }
            parseCalendarResponseInto(resp.data, startDate, endDate, merged);
        }
        return new ArrayList<>(merged.values());
    }

    public static void parseCalendarResponseInto(
            Object dataObj, String startDate, String endDate, Map<String, CalendarDayInfo> out
    ) {
        Map<String, Object> data = JsonMini.asMap(dataObj);
        if (data == null) return;

        List<Object> lifelogList = firstList(data, "dailyLifelogList", "daily_lifelog_list");
        if (lifelogList != null) {
            for (Object itemObj : lifelogList) {
                Map<String, Object> item = JsonMini.asMap(itemObj);
                if (item == null) continue;
                String date = firstNonEmptyStr(item, "localDate", "local_date", "date", "day");
                if (date.isEmpty()) continue;
                if (!isDateInRange(date, startDate, endDate)) continue;
                boolean hasLog = firstBool(item, false, "hasLog", "has_log", "hasData", "has_data");
                boolean hasSummary = firstBool(item, false, "hasSummary", "has_summary");
                // If neither boolean key exists at all, assume presence in list implies data
                if (!hasAnyKey(item, "hasLog", "has_log", "hasData", "has_data", "hasSummary", "has_summary")) {
                    hasLog = true;
                }
                if (hasLog || hasSummary) {
                    CalendarDayInfo cur = out.get(date);
                    if (cur == null) {
                        out.put(date, new CalendarDayInfo(date, hasLog, hasSummary));
                    } else {
                        cur.hasLog = cur.hasLog || hasLog;
                        cur.hasSummary = cur.hasSummary || hasSummary;
                    }
                }
            }
        }

        List<Object> summaryList = firstList(data, "dailySummaryList", "daily_summary_list");
        if (summaryList != null) {
            for (Object itemObj : summaryList) {
                if (itemObj instanceof String) {
                    String date = ((String) itemObj).trim();
                    if (!date.isEmpty() && isDateInRange(date, startDate, endDate)) {
                        CalendarDayInfo cur = out.get(date);
                        if (cur == null) out.put(date, new CalendarDayInfo(date, false, true));
                        else cur.hasSummary = true;
                    }
                    continue;
                }
                Map<String, Object> item = JsonMini.asMap(itemObj);
                if (item == null) continue;
                String date = firstNonEmptyStr(item, "localDate", "local_date", "date", "journalDate", "day");
                if (date.isEmpty() || !isDateInRange(date, startDate, endDate)) continue;
                boolean hasSummary = firstBool(item, true, "hasSummary", "has_summary", "hasData", "has_data");
                if (hasSummary) {
                    CalendarDayInfo cur = out.get(date);
                    if (cur == null) out.put(date, new CalendarDayInfo(date, false, true));
                    else cur.hasSummary = true;
                }
            }
        }
    }

    public static List<EventRecord> fetchDayEvents(AuthSnapshot auth, String date, String timezone) throws Exception {
        String rawQuery = "date=" + urlEncodeRfc3986(date) + "&timezone=" + urlEncodeRfc3986(timezone);
        ApiResponse resp = executeSignedRequest(auth, "GET", "/lifelog/api/v3/events", rawQuery, null);
        if (!resp.ok && (resp.httpCode == 404 || resp.httpCode == 405)) {
            resp = executeSignedRequest(auth, "GET", "/lifelog/api/v2/events", rawQuery, null);
        }
        if (!resp.ok) {
            throw new IOException(formatApiError("事件列表 /lifelog/api/v3/events", resp));
        }
        return parseEventsListData(resp.data);
    }

    public static List<EventRecord> parseEventsListData(Object dataObj) {
        List<EventRecord> out = new ArrayList<>();
        List<Object> arr = null;
        if (dataObj instanceof List) {
            arr = JsonMini.asList(dataObj);
        } else if (dataObj instanceof Map) {
            Map<String, Object> m = JsonMini.asMap(dataObj);
            arr = firstList(m, "events", "timelineEvents", "list", "items", "records");
        }
        if (arr == null) return out;
        for (Object itemObj : arr) {
            Map<String, Object> item = JsonMini.asMap(itemObj);
            if (item == null) continue;
            EventRecord ev = new EventRecord();
            ev.rawListItem = item;
            populateEventMetadata(ev, item);
            parseTranscriptSources(ev, item);
            out.add(ev);
        }
        return out;
    }

    public static EventRecord fetchEventFull(AuthSnapshot auth, String eventId, EventRecord baseEvent) throws Exception {
        String path = "/lifelog/api/v2/events/" + urlEncodeRfc3986(eventId) + "/full";
        ApiResponse resp = executeSignedRequest(auth, "GET", path, "", null);
        if (!resp.ok) {
            throw new IOException(formatApiError("事件详情 " + path, resp));
        }
        return parseEventFullData(resp.data, baseEvent);
    }

    public static EventRecord parseEventFullData(Object dataObj, EventRecord baseEvent) {
        EventRecord ev = (baseEvent != null) ? baseEvent : new EventRecord();
        Map<String, Object> data = JsonMini.asMap(dataObj);
        if (data == null) return ev;
        ev.rawFullData = data;

        // LifelogEventFullResponseD2c wraps metadata in data.event, with transcriptionContents as sibling!
        Map<String, Object> eventMap = JsonMini.getMap(data, "event");
        if (eventMap != null) {
            populateEventMetadata(ev, eventMap);
        }
        populateEventMetadata(ev, data);

        // Clear any partial clips from list item if full response provides transcripts
        int beforeClips = ev.clips.size();
        List<TranscriptClip> fullClips = new ArrayList<>();
        extractTranscriptsInto(data, fullClips);
        if (eventMap != null) {
            extractTranscriptsInto(eventMap, fullClips);
        }
        if (!fullClips.isEmpty()) {
            ev.clips.clear();
            ev.clips.addAll(fullClips);
        } else if (beforeClips == 0) {
            // Nothing to replace
        }
        return ev;
    }

    public static JournalRecord fetchDailyJournal(AuthSnapshot auth, String date, String timezone) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("journalDate", date);
        body.put("periodType", "daily");
        body.put("timezone", timezone);

        ApiResponse resp = executeSignedRequest(auth, "POST", "/lifelog/api/v1/journal/detail", "", JsonMini.stringify(body));
        if (!resp.ok) {
            // 404 or "not found" simply means no daily journal was generated for this date
            if (resp.httpCode == 404 || isNotFoundCode(resp)) {
                return null;
            }
            throw new IOException(formatApiError("每日总结 /lifelog/api/v1/journal/detail", resp));
        }
        return parseJournalDetailData(date, resp.data);
    }

    public static JournalRecord parseJournalDetailData(String date, Object dataObj) {
        Map<String, Object> data = JsonMini.asMap(dataObj);
        if (data == null || data.isEmpty()) return null;

        JournalRecord jr = new JournalRecord();
        jr.date = firstNonEmptyStr(data, "periodStart", "journalDate", "date");
        if (jr.date.isEmpty()) jr.date = date;
        jr.id = firstNonEmptyStr(data, "id", "journalId");
        jr.title = firstNonEmptyStr(data, "title");
        jr.generatedAt = firstNonEmptyStr(data, "generatedAt", "updatedAt", "createdAt");
        jr.rawData = data;

        List<Object> sections = firstList(data, "sections");
        if (sections != null) {
            for (Object secObj : sections) {
                Map<String, Object> secMap = JsonMini.asMap(secObj);
                if (secMap == null) continue;
                JournalSection sec = new JournalSection();
                sec.title = firstNonEmptyStr(secMap, "title", "name");
                List<Object> blocks = firstList(secMap, "blocks");
                if (blocks != null) {
                    for (Object blkObj : blocks) {
                        String text = extractJournalBlockText(blkObj);
                        if (!text.isEmpty()) {
                            sec.blocks.add(text);
                        }
                    }
                }
                if (!sec.blocks.isEmpty()) {
                    jr.sections.add(sec);
                }
            }
        }

        // Fallback if top-level summary/content exists without sections
        if (jr.sections.isEmpty()) {
            String direct = firstNonEmptyStr(data, "content", "summary", "summaryContent", "markdown", "md");
            if (!direct.isEmpty()) {
                JournalSection sec = new JournalSection();
                sec.title = "每日回顾";
                sec.blocks.add(cleanRichText(direct));
                jr.sections.add(sec);
            }
        }
        return jr.hasContent() ? jr : null;
    }

    public static List<DiaryRecord> fetchDiaries(
            AuthSnapshot auth, String startDate, String endDate, AtomicBoolean cancel
    ) throws Exception {
        List<DiaryRecord> matched = new ArrayList<>();
        Set<String> seenIds = new LinkedHashSet<>();
        boolean flatQuery = false;
        int pageSize = 50;

        for (int page = 1; page <= 100; page++) {
            if (cancel != null && cancel.get()) break;

            Map<String, Object> body = new LinkedHashMap<>();
            if (flatQuery) {
                body.put("page", page);
                body.put("size", pageSize);
            } else {
                Map<String, Object> pq = new LinkedHashMap<>();
                pq.put("page", page);
                pq.put("size", pageSize);
                body.put("pageQuery", pq);
            }

            ApiResponse resp = executeSignedRequest(auth, "POST", "/lifelog/api/v1/diary/list", "", JsonMini.stringify(body));
            if (!resp.ok && !flatQuery && page == 1 && isParamFormatError(resp)) {
                flatQuery = true;
                Map<String, Object> flatBody = new LinkedHashMap<>();
                flatBody.put("page", page);
                flatBody.put("size", pageSize);
                resp = executeSignedRequest(auth, "POST", "/lifelog/api/v1/diary/list", "", JsonMini.stringify(flatBody));
            }
            if (!resp.ok) {
                throw new IOException(formatApiError("小雷日记 /lifelog/api/v1/diary/list", resp));
            }

            DiaryPage parsed = parseDiaryListPage(resp.data);
            if (parsed.records.isEmpty()) break;

            boolean allOlderThanStart = !safeTrim(startDate).isEmpty();
            for (DiaryRecord dr : parsed.records) {
                String uniq = !dr.diaryId.isEmpty() ? dr.diaryId : (dr.date + "|" + dr.title);
                if (!seenIds.add(uniq)) continue;
                if (!dr.date.isEmpty() && dr.date.compareTo(startDate) >= 0) {
                    allOlderThanStart = false;
                }
                if (dr.date.isEmpty() || isDateInRange(dr.date, startDate, endDate)) {
                    matched.add(dr);
                }
            }

            if (allOlderThanStart) break;
            if (parsed.totalPages > 0 && page >= parsed.totalPages) break;
            if (parsed.records.size() < pageSize && parsed.totalPages <= 0) break;
        }
        return matched;
    }

    public static final class DiaryPage {
        public final List<DiaryRecord> records = new ArrayList<>();
        public int totalPages;
        public int total;
    }

    public static DiaryPage parseDiaryListPage(Object dataObj) {
        DiaryPage page = new DiaryPage();
        List<Object> arr = null;
        if (dataObj instanceof List) {
            arr = JsonMini.asList(dataObj);
        } else if (dataObj instanceof Map) {
            Map<String, Object> m = JsonMini.asMap(dataObj);
            page.totalPages = JsonMini.getInt(m, "totalPages", 0);
            page.total = JsonMini.getInt(m, "total", 0);
            arr = firstList(m, "records", "list", "items", "diaries");
        }
        if (arr == null) return page;
        for (Object itemObj : arr) {
            Map<String, Object> item = JsonMini.asMap(itemObj);
            if (item == null) continue;
            DiaryRecord dr = new DiaryRecord();
            dr.rawData = item;
            dr.diaryId = firstNonEmptyStr(item, "diaryId", "id");
            dr.date = normalizeDatePrefix(firstNonEmptyStr(item, "diaryDate", "date", "localDate"));
            dr.title = firstNonEmptyStr(item, "title");
            dr.summary = firstNonEmptyStr(item, "summary");
            dr.content = firstNonEmptyStr(item, "content");
            dr.generatedAt = firstNonEmptyStr(item, "generatedAt", "updatedAt", "createdAt");
            page.records.add(dr);
        }
        return page;
    }

    // ==================== Signed HTTP Transport ====================

    public static ApiResponse executeSignedRequest(
            AuthSnapshot auth,
            String method,
            String path,
            String rawQuery,
            String jsonBody
    ) throws Exception {
        IOException lastIo = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                ApiResponse resp = executeSignedRequestOnce(auth, method, path, rawQuery, jsonBody);
                if (resp.httpCode >= 500 && attempt == 0) {
                    try { Thread.sleep(500); } catch (InterruptedException ignored) {}
                    continue;
                }
                return resp;
            } catch (IOException e) {
                lastIo = e;
                if (attempt == 0) {
                    try { Thread.sleep(500); } catch (InterruptedException ignored) {}
                }
            }
        }
        throw lastIo != null ? lastIo : new IOException("网络请求失败");
    }

    private static ApiResponse executeSignedRequestOnce(
            AuthSnapshot auth,
            String method,
            String path,
            String rawQuery,
            String jsonBody
    ) throws Exception {
        String normalizedPath = (path == null || path.isEmpty()) ? "/" : (path.startsWith("/") ? path : ("/" + path));
        String query = (rawQuery == null) ? "" : rawQuery;
        String fullUrl = auth.baseUrl + normalizedPath + (query.isEmpty() ? "" : ("?" + query));
        byte[] bodyBytes = (jsonBody != null) ? jsonBody.getBytes(StandardCharsets.UTF_8) : new byte[0];

        SigningPair pair = resolveSigningPair(auth);
        String nonce = UUID.randomUUID().toString().replace("-", "").toLowerCase(Locale.US);
        String timestampSec = String.valueOf(System.currentTimeMillis() / 1000L);
        Map<String, String> signHeaders = signDomesticTcl1(
                method, normalizedPath, query, bodyBytes,
                pair.appId, pair.appSecret, nonce, timestampSec
        );

        HttpURLConnection conn = (HttpURLConnection) new URL(fullUrl).openConnection();
        conn.setRequestMethod(method);
        conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
        conn.setReadTimeout(READ_TIMEOUT_MS);
        conn.setDoInput(true);

        // Apply captured headers first (skipping stale signature/transport headers)
        Set<String> appliedLower = new LinkedHashSet<>();
        for (Map.Entry<String, String> e : auth.headers.entrySet()) {
            String k = e.getKey();
            String v = e.getValue();
            if (k == null || v == null || k.trim().isEmpty()) continue;
            String kl = k.toLowerCase(Locale.US);
            if (kl.equals("xtcl-nonce") || kl.equals("xtcl-timestamp")
                    || kl.equals("xtcl-authorization") || kl.equals("x-authorization")
                    || kl.equals("content-length") || kl.equals("host") || kl.equals("accept-encoding")) {
                continue;
            }
            conn.setRequestProperty(k, v);
            appliedLower.add(kl);
        }

        if (!appliedLower.contains("platform")) conn.setRequestProperty("platform", "android");
        if (!appliedLower.contains("time-zone")) conn.setRequestProperty("time-zone", auth.getTimezone());
        if (!appliedLower.contains("accept")) conn.setRequestProperty("Accept", "application/json");

        // Apply fresh TCL1 signature headers (overrides any stale xtcl-app)
        for (Map.Entry<String, String> e : signHeaders.entrySet()) {
            conn.setRequestProperty(e.getKey(), e.getValue());
        }

        if ("POST".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method)) {
            conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            conn.setDoOutput(true);
            conn.setFixedLengthStreamingMode(bodyBytes.length);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(bodyBytes);
            }
        }

        int httpCode = conn.getResponseCode();
        InputStream is = (httpCode >= 200 && httpCode < 400) ? conn.getInputStream() : conn.getErrorStream();
        String rawBody = readStreamUtf8(is);
        conn.disconnect();

        return parseApiEnvelope(httpCode, rawBody);
    }

    public static ApiResponse parseApiEnvelope(int httpCode, String rawBody) {
        if (rawBody == null) rawBody = "";
        if (httpCode < 200 || httpCode >= 300) {
            String msg = "HTTP " + httpCode;
            try {
                Map<String, Object> m = JsonMini.parseObject(rawBody);
                String mMsg = firstNonEmptyStr(m, "msg", "message", "error");
                if (!mMsg.isEmpty()) msg += " (" + mMsg + ")";
            } catch (Throwable ignored) {}
            return new ApiResponse(httpCode, rawBody, null, httpCode, msg, false);
        }
        String trimmed = rawBody.trim();
        if (trimmed.isEmpty()) {
            return new ApiResponse(httpCode, rawBody, null, 0, "", true);
        }
        try {
            Object parsed = JsonMini.parse(trimmed);
            if (!(parsed instanceof Map)) {
                return new ApiResponse(httpCode, rawBody, parsed, 0, "", true);
            }
            Map<String, Object> map = JsonMini.asMap(parsed);
            if (map.containsKey("code")) {
                int code = JsonMini.getInt(map, "code", -1);
                String msg = firstNonEmptyStr(map, "msg", "message", "errorMsg");
                boolean ok = (code == 0 || code == 200);
                if (!ok && Boolean.TRUE.equals(map.get("success"))) {
                    ok = true;
                }
                Object data = map.containsKey("data") ? map.get("data") : map;
                return new ApiResponse(httpCode, rawBody, data, code, msg, ok);
            }
            Object data = map.containsKey("data") ? map.get("data") : map;
            return new ApiResponse(httpCode, rawBody, data, 0, "", true);
        } catch (Throwable t) {
            return new ApiResponse(httpCode, rawBody, null, -1, "JSON 解析失败: " + t.getMessage(), false);
        }
    }

    // ==================== Field Extractors ====================

    private static void populateEventMetadata(EventRecord ev, Map<String, Object> m) {
        if (m == null) return;
        String id = firstNonEmptyStr(m, "id", "eventId", "algorithmEventId");
        if (!id.isEmpty() && ev.eventId.isEmpty()) ev.eventId = id;

        String title = firstNonEmptyStr(m, "title", "eventTitle", "name");
        if (!title.isEmpty()) ev.title = title;

        String cat = firstNonEmptyStr(m, "category", "eventType", "flowType", "scene", "type");
        if (!cat.isEmpty()) ev.category = cat;

        String st = firstNonEmptyStr(m, "startTimeFormatted", "startTime", "beginTime");
        if (!st.isEmpty()) ev.startTime = st;

        String et = firstNonEmptyStr(m, "endTimeFormatted", "endTime", "finishTime");
        if (!et.isEmpty()) ev.endTime = et;

        String dur = firstNonEmptyStr(m, "audioLengthFormatted", "durationFormatted");
        if (dur.isEmpty()) {
            int sec = JsonMini.getInt(m, "audioLengthSeconds", -1);
            if (sec > 0) dur = formatDurationSeconds(sec);
        }
        if (!dur.isEmpty()) ev.duration = dur;

        String emo = firstNonEmptyStr(m, "emotion", "mood");
        if (!emo.isEmpty()) ev.emotion = emo;

        // Location / POI / Travel Route
        String loc = formatLocation(m);
        if (!loc.isEmpty()) ev.location = loc;

        String route = formatRoute(m);
        if (!route.isEmpty()) ev.route = route;

        // Participants / Attendees
        String part = formatParticipants(m);
        if (!part.isEmpty()) ev.participants = part;

        // Summary & Outline
        String summary = firstNonEmptyStr(m, "summaryContent", "summary");
        if (summary.isEmpty()) {
            String html = firstNonEmptyStr(m, "summaryHtml");
            if (!html.isEmpty()) summary = cleanRichText(html);
        }
        if (summary.isEmpty()) {
            summary = firstNonEmptyStr(m, "content", "description");
        }
        if (!summary.isEmpty()) ev.summary = cleanRichText(summary);

        String outline = formatFlexibleText(m.get("outline"));
        if (!outline.isEmpty()) ev.outline = outline;
    }

    private static void parseTranscriptSources(EventRecord ev, Map<String, Object> m) {
        extractTranscriptsInto(m, ev.clips);
    }

    private static void extractTranscriptsInto(Map<String, Object> container, List<TranscriptClip> out) {
        if (container == null) return;

        // 1. D2C transcriptionContents: [ { sourceType, clips: [ { speakerType, speakerName, content, translateContent, startTime, endTime } ] } ]
        List<Object> tcList = firstList(container, "transcriptionContents");
        if (tcList != null) {
            for (Object tcObj : tcList) {
                Map<String, Object> tcMap = JsonMini.asMap(tcObj);
                if (tcMap == null) continue;
                List<Object> clips = firstList(tcMap, "clips", "messages", "items");
                if (clips != null && !clips.isEmpty()) {
                    for (Object clipObj : clips) {
                        TranscriptClip clip = parseSingleClip(clipObj);
                        if (clip != null) out.add(clip);
                    }
                } else {
                    String direct = firstNonEmptyStr(tcMap, "content", "text");
                    if (!direct.isEmpty()) {
                        TranscriptClip clip = new TranscriptClip();
                        clip.speaker = formatSpeaker(
                                firstNonEmptyStr(tcMap, "speakerName", "speaker"),
                                firstNonEmptyStr(tcMap, "speakerType", "role"));
                        clip.content = direct;
                        out.add(clip);
                    }
                }
            }
        }

        // 2. transcriptionInfos: [ { messages: [...], clips: [...], speakerName, content, ... } ]
        if (out.isEmpty()) {
            List<Object> tiList = firstList(container, "transcriptionInfos");
            if (tiList != null) {
                for (Object tiObj : tiList) {
                    Map<String, Object> tiMap = JsonMini.asMap(tiObj);
                    if (tiMap == null) continue;
                    List<Object> msgs = firstList(tiMap, "messages", "clips", "items");
                    if (msgs != null && !msgs.isEmpty()) {
                        for (Object msgObj : msgs) {
                            TranscriptClip clip = parseSingleClip(msgObj);
                            if (clip != null) out.add(clip);
                        }
                    } else {
                        TranscriptClip clip = parseSingleClip(tiMap);
                        if (clip != null) out.add(clip);
                    }
                }
            }
        }

        // 3. originalList fallback
        if (out.isEmpty()) {
            List<Object> origList = firstList(container, "originalList", "transcriptions", "messages");
            if (origList != null) {
                for (Object itemObj : origList) {
                    TranscriptClip clip = parseSingleClip(itemObj);
                    if (clip != null) out.add(clip);
                }
            }
        }
    }

    private static TranscriptClip parseSingleClip(Object obj) {
        if (obj instanceof String) {
            String s = ((String) obj).trim();
            if (s.isEmpty()) return null;
            TranscriptClip c = new TranscriptClip();
            c.content = s;
            return c;
        }
        Map<String, Object> m = JsonMini.asMap(obj);
        if (m == null) return null;
        String content = firstNonEmptyStr(m, "content", "text", "sentence", "transcript");
        String trans = firstNonEmptyStr(m, "translateContent", "translation", "translatedText");
        if (content.isEmpty() && trans.isEmpty()) return null;

        TranscriptClip c = new TranscriptClip();
        c.speakerType = firstNonEmptyStr(m, "speakerType", "role", "speakerRole");
        c.speaker = formatSpeaker(firstNonEmptyStr(m, "speakerName", "speaker", "name"), c.speakerType);
        c.startTime = firstNonEmptyStr(m, "startTimeFormatted", "startTime", "timestamp", "time");
        c.endTime = firstNonEmptyStr(m, "endTimeFormatted", "endTime");
        c.content = content;
        c.translateContent = trans;
        return c;
    }

    private static String extractJournalBlockText(Object blkObj) {
        if (blkObj instanceof String) return cleanRichText((String) blkObj);
        Map<String, Object> blk = JsonMini.asMap(blkObj);
        if (blk == null) return "";

        StringBuilder sb = new StringBuilder();
        String title = firstNonEmptyStr(blk, "title");

        Object payloadObj = blk.get("contentPayload");
        String payloadText = extractPayloadText(payloadObj);
        String directContent = formatFlexibleText(blk.get("content"));

        String body = !payloadText.isEmpty() ? payloadText : directContent;
        if (!title.isEmpty() && !body.contains(title)) {
            sb.append("**").append(title).append("**");
            if (!body.isEmpty()) sb.append("\n").append(body);
        } else {
            sb.append(body);
        }
        return sb.toString().trim();
    }

    private static String extractPayloadText(Object payloadObj) {
        if (payloadObj == null) return "";
        if (payloadObj instanceof String) {
            String s = ((String) payloadObj).trim();
            if (s.startsWith("{") || s.startsWith("[")) {
                try {
                    return extractPayloadText(JsonMini.parse(s));
                } catch (Throwable ignored) {}
            }
            return cleanRichText(s);
        }
        if (payloadObj instanceof Map) {
            Map<String, Object> m = JsonMini.asMap(payloadObj);
            String text = firstNonEmptyStr(m, "md", "markdown", "text", "content", "summary", "body", "description");
            if (!text.isEmpty()) return cleanRichText(text);
            String html = firstNonEmptyStr(m, "html");
            if (!html.isEmpty()) return cleanRichText(html);
            List<Object> items = firstList(m, "items", "list", "bullets", "points", "tasks", "todos");
            if (items != null && !items.isEmpty()) {
                return formatListItems(items);
            }
            return "";
        }
        if (payloadObj instanceof List) {
            return formatListItems(JsonMini.asList(payloadObj));
        }
        return "";
    }

    private static String formatFlexibleText(Object obj) {
        if (obj == null) return "";
        if (obj instanceof String) return cleanRichText((String) obj);
        if (obj instanceof List) return formatListItems(JsonMini.asList(obj));
        if (obj instanceof Map) return extractPayloadText(obj);
        return String.valueOf(obj).trim();
    }

    private static String formatListItems(List<Object> items) {
        if (items == null || items.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (Object it : items) {
            String line;
            if (it instanceof String) {
                line = cleanRichText((String) it);
            } else if (it instanceof Map) {
                Map<String, Object> m = JsonMini.asMap(it);
                String t = firstNonEmptyStr(m, "title", "name", "label");
                String c = firstNonEmptyStr(m, "content", "text", "desc", "description", "summary", "value");
                if (!t.isEmpty() && !c.isEmpty()) line = "**" + t + "**：" + cleanRichText(c);
                else if (!c.isEmpty()) line = cleanRichText(c);
                else line = t;
            } else {
                line = it != null ? String.valueOf(it).trim() : "";
            }
            if (!line.isEmpty()) {
                if (sb.length() > 0) sb.append("\n");
                sb.append("- ").append(line);
            }
        }
        return sb.toString();
    }

    private static String formatLocation(Map<String, Object> m) {
        String direct = firstNonEmptyStr(m, "locationName", "poiName");
        String addr = firstNonEmptyStr(m, "poiAddress", "address");
        Map<String, Object> locMap = JsonMini.getMap(m, "location");
        if (locMap != null) {
            if (direct.isEmpty()) direct = firstNonEmptyStr(locMap, "poiName", "name", "locationName", "marker");
            if (addr.isEmpty()) addr = firstNonEmptyStr(locMap, "poiAddress", "address");
        } else if (direct.isEmpty()) {
            direct = firstNonEmptyStr(m, "location");
        }
        if (!direct.isEmpty() && !addr.isEmpty() && !direct.contains(addr)) {
            return direct + " (" + addr + ")";
        }
        return !direct.isEmpty() ? direct : addr;
    }

    private static String formatRoute(Map<String, Object> m) {
        String from = extractPoiLabel(m.get("fromPoi"));
        String to = extractPoiLabel(m.get("toPoi"));
        if (from.isEmpty() && to.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        sb.append(from.isEmpty() ? "?" : from).append(" → ").append(to.isEmpty() ? "?" : to);
        int dist = JsonMini.getInt(m, "distanceMeters", 0);
        if (dist > 0) {
            if (dist >= 1000) {
                sb.append(String.format(Locale.US, " (%.1f km)", dist / 1000.0));
            } else {
                sb.append(" (").append(dist).append(" m)");
            }
        }
        String mode = firstNonEmptyStr(m, "travelMode");
        if (!mode.isEmpty()) sb.append(" · ").append(mode);
        return sb.toString();
    }

    private static String extractPoiLabel(Object poiObj) {
        if (poiObj instanceof String) return ((String) poiObj).trim();
        Map<String, Object> m = JsonMini.asMap(poiObj);
        if (m == null) return "";
        return firstNonEmptyStr(m, "poiName", "name", "marker", "address", "poiAddress");
    }

    private static String formatParticipants(Map<String, Object> m) {
        List<String> names = new ArrayList<>();
        for (String key : new String[]{"attendees", "participants"}) {
            Object val = m.get(key);
            if (val instanceof List) {
                for (Object item : JsonMini.asList(val)) {
                    if (item instanceof String) {
                        String s = ((String) item).trim();
                        if (!s.isEmpty() && !names.contains(s)) names.add(s);
                    } else if (item instanceof Map) {
                        String n = firstNonEmptyStr(JsonMini.asMap(item), "name", "contactName", "speakerName", "nickname");
                        if (!n.isEmpty() && !names.contains(n)) names.add(n);
                    }
                }
            } else if (val instanceof String) {
                String s = ((String) val).trim();
                if (!s.isEmpty() && !names.contains(s)) names.add(s);
            }
        }
        String contact = firstNonEmptyStr(m, "contactName");
        if (!contact.isEmpty() && !names.contains(contact)) names.add(contact);
        if (!names.isEmpty()) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < names.size(); i++) {
                if (i > 0) sb.append("、");
                sb.append(names.get(i));
            }
            return sb.toString();
        }
        int cnt = JsonMini.getInt(m, "participantCount", 0);
        return cnt > 0 ? (cnt + " 人") : "";
    }

    private static String formatSpeaker(String name, String type) {
        String n = safeTrim(name);
        String t = safeTrim(type).toLowerCase(Locale.US);
        if (!n.isEmpty()) return n;
        if (t.equals("host") || t.equals("self") || t.equals("me") || t.equals("owner") || t.equals("wearer")) {
            return "我";
        }
        if (t.equals("guest") || t.equals("other")) {
            return "对方";
        }
        return safeTrim(type);
    }

    // ==================== Markdown & ZIP Rendering ====================

    public static String buildMergedMarkdown(
            List<DayBundle> bundles, String rangeLabel, String timezone, ExportResult stats
    ) {
        StringBuilder sb = new StringBuilder(4096);
        sb.append("# 雷鸟全天智记导出（").append(rangeLabel).append("）\n\n");
        sb.append("- 导出时间：").append(formatDateTime(System.currentTimeMillis())).append("\n");
        sb.append("- 时区：").append(timezone).append("\n");
        sb.append("- 汇总统计：").append(stats.exportedDays).append(" 天有记录 · ")
                .append(stats.totalEvents).append(" 个事件 · ")
                .append(stats.totalClips).append(" 条转写 · ")
                .append(stats.totalJournals).append(" 篇每日总结 · ")
                .append(stats.totalDiaries).append(" 篇小雷日记\n\n");
        sb.append("---\n\n");

        for (int i = 0; i < bundles.size(); i++) {
            sb.append(buildSingleDayMarkdown(bundles.get(i)));
            if (i < bundles.size() - 1) {
                sb.append("\n---\n\n");
            }
        }
        return sb.toString();
    }

    public static String buildSingleDayMarkdown(DayBundle day) {
        StringBuilder sb = new StringBuilder(1024);
        sb.append("# ").append(day.date).append("\n\n");

        // 1. Daily Journal Summary
        if (day.journal != null && day.journal.hasContent()) {
            sb.append("## 📝 每日总结");
            if (!day.journal.title.isEmpty()) {
                sb.append("：").append(day.journal.title);
            }
            sb.append("\n\n");
            for (JournalSection sec : day.journal.sections) {
                if (!sec.title.isEmpty()) {
                    sb.append("### ").append(sec.title).append("\n\n");
                }
                for (String blk : sec.blocks) {
                    sb.append(blk).append("\n\n");
                }
            }
        }

        // 2. Xiaolei Diaries
        if (!day.diaries.isEmpty()) {
            sb.append("## 🐾 小雷日记\n\n");
            for (DiaryRecord dr : day.diaries) {
                if (!dr.title.isEmpty()) {
                    sb.append("### ").append(dr.title).append("\n\n");
                }
                if (!dr.summary.isEmpty() && !dr.content.contains(dr.summary)) {
                    sb.append("> ").append(dr.summary.replace("\n", "\n> ")).append("\n\n");
                }
                if (!dr.content.isEmpty()) {
                    sb.append(cleanRichText(dr.content)).append("\n\n");
                }
            }
        }

        // 3. Events & Full Transcripts
        if (!day.events.isEmpty()) {
            sb.append("## 🎙️ 事件与完整转写（共 ").append(day.events.size()).append(" 条）\n\n");
            for (int i = 0; i < day.events.size(); i++) {
                EventRecord ev = day.events.get(i);
                sb.append("### ").append(i + 1).append(". ");
                if (!ev.startTime.isEmpty()) {
                    sb.append("[").append(ev.startTime);
                    if (!ev.endTime.isEmpty() && !ev.endTime.equals(ev.startTime)) {
                        sb.append(" - ").append(ev.endTime);
                    }
                    sb.append("] ");
                }
                sb.append(ev.title.isEmpty() ? ("事件 " + (ev.eventId.isEmpty() ? (i + 1) : ev.eventId)) : ev.title);
                sb.append("\n\n");

                List<String> meta = new ArrayList<>();
                if (!ev.category.isEmpty()) meta.add("类型：" + ev.category);
                if (!ev.duration.isEmpty()) meta.add("时长：" + ev.duration);
                if (!ev.location.isEmpty()) meta.add("地点：" + ev.location);
                if (!ev.route.isEmpty()) meta.add("行程：" + ev.route);
                if (!ev.participants.isEmpty()) meta.add("参与人：" + ev.participants);
                if (!ev.emotion.isEmpty()) meta.add("情绪：" + ev.emotion);
                if (!meta.isEmpty()) {
                    sb.append("- ").append(join(meta, " | ")).append("\n\n");
                }

                if (!ev.summary.isEmpty()) {
                    sb.append("**摘要**\n\n").append(ev.summary).append("\n\n");
                }
                if (!ev.outline.isEmpty()) {
                    sb.append("**提纲**\n\n").append(ev.outline).append("\n\n");
                }
                if (!ev.clips.isEmpty()) {
                    sb.append("**完整转写**\n\n");
                    for (TranscriptClip clip : ev.clips) {
                        sb.append("- ");
                        if (!clip.startTime.isEmpty()) {
                            sb.append("`").append(clip.startTime).append("` ");
                        }
                        if (!clip.speaker.isEmpty()) {
                            sb.append("**").append(clip.speaker).append("**：");
                        }
                        sb.append(clip.content);
                        if (!clip.translateContent.isEmpty() && !clip.translateContent.equals(clip.content)) {
                            sb.append("\n  > 译：").append(clip.translateContent);
                        }
                        sb.append("\n");
                    }
                    sb.append("\n");
                }
            }
        }

        if (!day.errors.isEmpty()) {
            sb.append("> ⚠ 本日导出警告：").append(join(day.errors, "；")).append("\n\n");
        }
        return sb.toString();
    }

    public static byte[] buildZipArchiveBytes(
            List<DayBundle> bundles,
            String mergedMd,
            String rangeLabel,
            String timezone,
            boolean includeRawJson,
            ExportResult stats
    ) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(8192);
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            // 1. README.md index
            StringBuilder readme = new StringBuilder();
            readme.append("# 雷鸟全天智记导出包（").append(rangeLabel).append("）\n\n");
            readme.append("- 导出时间：").append(formatDateTime(System.currentTimeMillis())).append("\n");
            readme.append("- 时区：").append(timezone).append("\n");
            readme.append("- 统计：").append(stats.exportedDays).append(" 天 · ")
                    .append(stats.totalEvents).append(" 个事件 · ")
                    .append(stats.totalClips).append(" 条转写 · ")
                    .append(stats.totalJournals).append(" 篇总结 · ")
                    .append(stats.totalDiaries).append(" 篇日记\n\n");
            readme.append("## 目录\n\n");
            readme.append("- [ALL_LIFELOG.md](ALL_LIFELOG.md)（全部合并单文件）\n");
            if (includeRawJson) {
                readme.append("- [raw_data.json](raw_data.json)（完整原始云端 JSON 备份）\n");
            }
            for (DayBundle b : bundles) {
                String fname = "days/" + sanitizeFilePart(b.date) + ".md";
                readme.append("- [").append(b.date).append("](").append(fname).append(")（事件 ")
                        .append(b.events.size()).append("，总结 ")
                        .append((b.journal != null && b.journal.hasContent()) ? "有" : "无")
                        .append("，日记 ").append(b.diaries.size()).append("）\n");
            }
            putZipUtf8(zos, "README.md", readme.toString());

            // 2. Merged ALL_LIFELOG.md
            putZipUtf8(zos, "ALL_LIFELOG.md", mergedMd);

            // 3. Per-day Markdown files (ready for Obsidian / Logseq / Notion import)
            for (DayBundle b : bundles) {
                String fname = "days/" + sanitizeFilePart(b.date) + ".md";
                putZipUtf8(zos, fname, buildSingleDayMarkdown(b));
            }

            // 4. Optional raw_data.json
            if (includeRawJson) {
                Map<String, Object> root = new LinkedHashMap<>();
                root.put("exportedAt", formatDateTime(System.currentTimeMillis()));
                root.put("range", rangeLabel);
                root.put("timezone", timezone);
                List<Object> daysJson = new ArrayList<>();
                for (DayBundle b : bundles) {
                    Map<String, Object> dm = new LinkedHashMap<>();
                    dm.put("date", b.date);
                    if (b.journal != null && b.journal.rawData != null) {
                        dm.put("journal", b.journal.rawData);
                    }
                    if (!b.diaries.isEmpty()) {
                        List<Object> dl = new ArrayList<>();
                        for (DiaryRecord dr : b.diaries) {
                            dl.add(dr.rawData != null ? dr.rawData : dr.content);
                        }
                        dm.put("diaries", dl);
                    }
                    if (!b.events.isEmpty()) {
                        List<Object> el = new ArrayList<>();
                        for (EventRecord ev : b.events) {
                            Map<String, Object> em = new LinkedHashMap<>();
                            em.put("eventId", ev.eventId);
                            if (ev.rawListItem != null) em.put("listItem", ev.rawListItem);
                            if (ev.rawFullData != null) em.put("full", ev.rawFullData);
                            el.add(em);
                        }
                        dm.put("events", el);
                    }
                    if (!b.errors.isEmpty()) dm.put("errors", b.errors);
                    daysJson.add(dm);
                }
                root.put("days", daysJson);
                putZipUtf8(zos, "raw_data.json", JsonMini.stringify(root));
            }
        }
        return baos.toByteArray();
    }

    private static void putZipUtf8(ZipOutputStream zos, String name, String content) throws IOException {
        ZipEntry entry = new ZipEntry(name);
        zos.putNextEntry(entry);
        zos.write(content.getBytes(StandardCharsets.UTF_8));
        zos.closeEntry();
    }

    // ==================== Storage & Android Share ====================

    private static final class SavedFileInfo {
        String displayPath = "";
        Uri shareUri;
        File mirrorFile;
    }

    private static SavedFileInfo saveOutputBytes(
            Context ctx, String fileName, String mimeType, byte[] bytes
    ) throws IOException {
        SavedFileInfo info = new SavedFileInfo();

        // 1. Always write app-private mirror under getExternalFilesDir("lifelog_exports") or cacheDir
        File baseDir = ctx.getExternalFilesDir("lifelog_exports");
        if (baseDir == null) baseDir = new File(ctx.getCacheDir(), "lifelog_exports");
        if (!baseDir.exists()) baseDir.mkdirs();
        File mirror = new File(baseDir, fileName);
        try (FileOutputStream fos = new FileOutputStream(mirror)) {
            fos.write(bytes);
        }
        info.mirrorFile = mirror;

        // 2. Save to public Download/RayNeo_Lifelog/ (Scoped Storage MediaStore on API 29+, direct File on API <= 28)
        if (Build.VERSION.SDK_INT >= 29) {
            try {
                ContentResolver cr = ctx.getContentResolver();
                ContentValues cv = new ContentValues();
                cv.put(MediaStore.Downloads.DISPLAY_NAME, fileName);
                cv.put(MediaStore.Downloads.MIME_TYPE, mimeType);
                cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/RayNeo_Lifelog");
                cv.put(MediaStore.Downloads.IS_PENDING, 1);

                Uri uri = cr.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                if (uri != null) {
                    try (OutputStream os = cr.openOutputStream(uri)) {
                        if (os != null) os.write(bytes);
                    }
                    ContentValues done = new ContentValues();
                    done.put(MediaStore.Downloads.IS_PENDING, 0);
                    cr.update(uri, done, null, null);
                    info.shareUri = uri;
                    info.displayPath = "Download/RayNeo_Lifelog/" + fileName;
                    return info;
                }
            } catch (Throwable t) {
                Log.w(TAG, "MediaStore Downloads write failed, falling back to mirror: " + t.getMessage());
            }
        } else {
            try {
                File pubDir = new File(
                        Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                        "RayNeo_Lifelog");
                if (!pubDir.exists()) pubDir.mkdirs();
                File pubFile = new File(pubDir, fileName);
                try (FileOutputStream fos = new FileOutputStream(pubFile)) {
                    fos.write(bytes);
                }
                info.displayPath = pubFile.getAbsolutePath();
                info.shareUri = tryResolveFileProviderUri(ctx, pubFile);
                return info;
            } catch (Throwable t) {
                Log.w(TAG, "Public Downloads write failed, using app mirror: " + t.getMessage());
            }
        }

        info.displayPath = mirror.getAbsolutePath();
        info.shareUri = tryResolveFileProviderUri(ctx, mirror);
        return info;
    }

    private static Uri tryResolveFileProviderUri(Context ctx, File file) {
        if (ctx == null || file == null) return null;
        String pkg = ctx.getPackageName();
        String[] authorities = new String[]{
                pkg + ".utilcode.fileprovider",
                pkg + ".flutter.share_provider"
        };
        try {
            Class<?> fpClass = Class.forName("androidx.core.content.FileProvider");
            java.lang.reflect.Method m = fpClass.getMethod("getUriForFile", Context.class, String.class, File.class);
            for (String auth : authorities) {
                try {
                    Object res = m.invoke(null, ctx, auth, file);
                    if (res instanceof Uri) return (Uri) res;
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
        return Uri.fromFile(file);
    }

    public static boolean launchSystemShare(Context ctx, ExportResult result) {
        if (ctx == null || result == null) return false;
        try {
            Intent intent = new Intent(Intent.ACTION_SEND);
            if (result.shareUri != null) {
                intent.setType(result.shareMimeType != null ? result.shareMimeType : "*/*");
                intent.putExtra(Intent.EXTRA_STREAM, result.shareUri);
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } else {
                intent.setType("text/plain");
                String preview = result.mergedMarkdown != null ? result.mergedMarkdown : "";
                if (preview.length() > 120000) preview = preview.substring(0, 120000) + "\n\n...（完整内容请见本地导出文件）";
                intent.putExtra(Intent.EXTRA_TEXT, preview);
            }
            intent.putExtra(Intent.EXTRA_SUBJECT, "雷鸟全天智记导出");
            Intent chooser = Intent.createChooser(intent, "分享雷鸟智记导出文件");
            chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            ctx.startActivity(chooser);
            return true;
        } catch (Throwable t) {
            Log.w(TAG, "launchSystemShare failed: " + t.getMessage());
            return false;
        }
    }

    // ==================== Date & Utility Helpers ====================

    public static String formatDateYmd(Date date) {
        return new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(date);
    }

    public static String daysAgoYmd(int daysAgo) {
        Calendar cal = Calendar.getInstance();
        cal.add(Calendar.DAY_OF_MONTH, -Math.max(0, daysAgo));
        return formatDateYmd(cal.getTime());
    }

    public static List<String[]> splitYearMonthChunks(String startYm, String endYm, int maxMonthsPerChunk) {
        List<String[]> out = new ArrayList<>();
        int[] s = parseYm(startYm);
        int[] e = parseYm(endYm);
        if (s == null || e == null) {
            out.add(new String[]{startYm, endYm});
            return out;
        }
        int curY = s[0], curM = s[1];
        int endTotal = e[0] * 12 + (e[1] - 1);
        while (curY * 12 + (curM - 1) <= endTotal) {
            int chunkStartTotal = curY * 12 + (curM - 1);
            int chunkEndTotal = Math.min(endTotal, chunkStartTotal + Math.max(1, maxMonthsPerChunk) - 1);
            int eY = chunkEndTotal / 12;
            int eM = (chunkEndTotal % 12) + 1;
            out.add(new String[]{
                    String.format(Locale.US, "%04d-%02d", curY, curM),
                    String.format(Locale.US, "%04d-%02d", eY, eM)
            });
            int nextTotal = chunkEndTotal + 1;
            curY = nextTotal / 12;
            curM = (nextTotal % 12) + 1;
        }
        return out;
    }

    public static List<String> enumerateDates(String startYmd, String endYmd, int maxDays) {
        List<String> out = new ArrayList<>();
        try {
            SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
            fmt.setLenient(false);
            Date dStart = fmt.parse(startYmd);
            Date dEnd = fmt.parse(endYmd);
            if (dStart == null || dEnd == null) return out;
            Calendar cal = Calendar.getInstance();
            cal.setTime(dStart);
            int count = 0;
            while (!cal.getTime().after(dEnd) && count < maxDays) {
                out.add(fmt.format(cal.getTime()));
                cal.add(Calendar.DAY_OF_MONTH, 1);
                count++;
            }
        } catch (Throwable ignored) {}
        return out;
    }

    private static int[] parseYm(String ym) {
        try {
            String s = safeTrim(ym).replace("/", "-");
            String[] parts = s.split("-");
            if (parts.length >= 2) {
                int y = Integer.parseInt(parts[0]);
                int m = Integer.parseInt(parts[1]);
                if (y >= 2000 && y <= 2100 && m >= 1 && m <= 12) {
                    return new int[]{y, m};
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static boolean isDateInRange(String date, String startDate, String endDate) {
        if (date == null || date.isEmpty()) return false;
        String d = normalizeDatePrefix(date);
        if (!safeTrim(startDate).isEmpty() && d.compareTo(startDate) < 0) return false;
        if (!safeTrim(endDate).isEmpty() && d.compareTo(endDate) > 0) return false;
        return true;
    }

    private static String normalizeDatePrefix(String s) {
        String t = safeTrim(s);
        if (t.length() >= 10 && t.charAt(4) == '-' && t.charAt(7) == '-') {
            return t.substring(0, 10);
        }
        return t;
    }

    private static String computeRangeLabel(
            List<DayBundle> bundles, String startDate, String endDate, boolean allHistory
    ) {
        if (!bundles.isEmpty()) {
            String first = bundles.get(0).date;
            String last = bundles.get(bundles.size() - 1).date;
            if (first.equals(last)) return first;
            return first + "_to_" + last;
        }
        if (allHistory) return "ALL_" + endDate;
        if (startDate.equals(endDate)) return startDate;
        return startDate + "_to_" + endDate;
    }

    private static String cleanRichText(String s) {
        if (s == null) return "";
        String out = s.replace("\r\n", "\n").replace("\r", "\n");
        if (out.indexOf('<') >= 0 && out.indexOf('>') >= 0) {
            out = HTML_BR_P.matcher(out).replaceAll("\n");
            out = HTML_TAG.matcher(out).replaceAll("");
            out = out.replace("&nbsp;", " ")
                    .replace("&amp;", "&")
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&quot;", "\"")
                    .replace("&#39;", "'");
        }
        out = MULTI_BLANK.matcher(out).replaceAll("\n\n");
        return out.trim();
    }

    public static String urlEncodeRfc3986(String s) {
        try {
            return URLEncoder.encode(s == null ? "" : s, "UTF-8")
                    .replace("+", "%20")
                    .replace("*", "%2A")
                    .replace("%7E", "~");
        } catch (Throwable t) {
            return s == null ? "" : s;
        }
    }

    private static String sanitizeFilePart(String s) {
        if (s == null || s.isEmpty()) return "export";
        return s.replaceAll("[^0-9A-Za-z._-]", "_");
    }

    private static String formatDurationSeconds(int totalSec) {
        if (totalSec < 60) return totalSec + "秒";
        int min = totalSec / 60;
        int sec = totalSec % 60;
        if (min < 60) return sec > 0 ? (min + "分" + sec + "秒") : (min + "分钟");
        int hr = min / 60;
        int remMin = min % 60;
        return hr + "小时" + remMin + "分";
    }

    private static String formatDateTime(long ms) {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date(ms));
    }

    private static String maskToken(String token) {
        if (token == null || token.isEmpty()) return "(空)";
        if (token.length() <= 10) return token.substring(0, Math.min(3, token.length())) + "***";
        return token.substring(0, 6) + "..." + token.substring(token.length() - 4);
    }

    private static String normalizeBaseUrl(String url) {
        String u = safeTrim(url);
        if (u.isEmpty()) return DEFAULT_BASE_URL;
        while (u.endsWith("/")) {
            u = u.substring(0, u.length() - 1);
        }
        return u.isEmpty() ? DEFAULT_BASE_URL : u;
    }

    private static Map<String, String> extractStringMap(Object obj) {
        LinkedHashMap<String, String> out = new LinkedHashMap<>();
        if (!(obj instanceof Map)) return out;
        for (Map.Entry<?, ?> e : ((Map<?, ?>) obj).entrySet()) {
            if (e.getKey() instanceof String && e.getValue() instanceof String) {
                String k = ((String) e.getKey()).trim();
                String v = (String) e.getValue();
                if (!k.isEmpty()) out.put(k, v);
            }
        }
        return out;
    }

    private static String findHeaderIgnoreCase(Map<String, String> map, String key) {
        if (map == null || key == null) return "";
        for (Map.Entry<String, String> e : map.entrySet()) {
            if (key.equalsIgnoreCase(e.getKey())) {
                return safeTrim(e.getValue());
            }
        }
        return "";
    }

    private static void removeHeaderIgnoreCase(Map<String, String> map, String key) {
        if (map == null || key == null) return;
        String found = null;
        for (String k : map.keySet()) {
            if (key.equalsIgnoreCase(k)) {
                found = k;
                break;
            }
        }
        if (found != null) map.remove(found);
    }

    private static String firstNonEmptyStr(Map<String, Object> m, String... keys) {
        if (m == null) return "";
        for (String k : keys) {
            Object v = m.get(k);
            if (v instanceof String) {
                String s = ((String) v).trim();
                if (!s.isEmpty()) return s;
            } else if (v instanceof Number) {
                return String.valueOf(v);
            }
        }
        return "";
    }

    private static List<Object> firstList(Map<String, Object> m, String... keys) {
        if (m == null) return null;
        for (String k : keys) {
            List<Object> l = JsonMini.getList(m, k);
            if (l != null) return l;
        }
        return null;
    }

    private static boolean firstBool(Map<String, Object> m, boolean def, String... keys) {
        if (m == null) return def;
        for (String k : keys) {
            if (!m.containsKey(k)) continue;
            Object v = m.get(k);
            if (v instanceof Boolean) return (Boolean) v;
            if (v instanceof Number) return ((Number) v).intValue() != 0;
            if (v instanceof String) {
                String s = ((String) v).trim().toLowerCase(Locale.US);
                if ("true".equals(s) || "1".equals(s) || "yes".equals(s)) return true;
                if ("false".equals(s) || "0".equals(s) || "no".equals(s)) return false;
            }
        }
        return def;
    }

    private static boolean hasAnyKey(Map<String, Object> m, String... keys) {
        if (m == null) return false;
        for (String k : keys) {
            if (m.containsKey(k)) return true;
        }
        return false;
    }

    private static boolean isParamFormatError(ApiResponse resp) {
        if (resp == null) return false;
        if (resp.httpCode == 400) return true;
        String m = (resp.apiMessage + " " + resp.rawBody).toLowerCase(Locale.US);
        return m.contains("param") || m.contains("format") || m.contains("invalid") || m.contains("yearmonth") || m.contains("参数");
    }

    private static boolean isNotFoundCode(ApiResponse resp) {
        if (resp == null) return false;
        if (resp.apiCode == 404) return true;
        String m = (resp.apiMessage + "").toLowerCase(Locale.US);
        return m.contains("not found") || m.contains("不存在") || m.contains("无数据");
    }

    private static String formatApiError(String label, ApiResponse resp) {
        if (resp.httpCode == 401 || resp.httpCode == 403 || resp.apiCode == 401 || resp.apiCode == 403) {
            return label + " 鉴权失败（HTTP " + resp.httpCode + " / code=" + resp.apiCode
                    + "）：登录态可能已过期，请回到 App「智记」页面刷新或重新登录。"
                    + (resp.apiMessage.isEmpty() ? "" : (" [" + resp.apiMessage + "]"));
        }
        String bodyPreview = resp.rawBody == null ? "" : resp.rawBody.trim();
        if (bodyPreview.length() > 180) bodyPreview = bodyPreview.substring(0, 180) + "...";
        return label + " 失败（HTTP " + resp.httpCode + " / code=" + resp.apiCode + "）"
                + (!resp.apiMessage.isEmpty() ? ("：" + resp.apiMessage) : ("：" + bodyPreview));
    }

    private static String readStreamUtf8(InputStream is) throws IOException {
        if (is == null) return "";
        ByteArrayOutputStream baos = new ByteArrayOutputStream(1024);
        byte[] buf = new byte[4096];
        int n;
        while ((n = is.read(buf)) != -1) {
            baos.write(buf, 0, n);
        }
        is.close();
        return new String(baos.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void emitProgress(ProgressListener cb, int pct, String stage, String logLine) {
        if (cb != null) {
            try {
                cb.onProgress(Math.max(0, Math.min(100, pct)), stage == null ? "" : stage, logLine == null ? "" : logLine);
            } catch (Throwable ignored) {}
        }
    }

    private static String join(List<String> items, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private static String safeTrim(String s) {
        return s == null ? "" : s.trim();
    }

    private static String safeMessage(Throwable t) {
        if (t == null) return "未知错误";
        String m = t.getMessage();
        return (m == null || m.trim().isEmpty()) ? t.getClass().getSimpleName() : m.trim();
    }
}
