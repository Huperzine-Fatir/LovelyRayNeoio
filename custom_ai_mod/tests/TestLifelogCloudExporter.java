import com.rayneo.airuntime.controller.RayNeoServerConfig;
import com.rayneo.customai.JsonMini;
import com.rayneo.customai.LifelogCloudExporter;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Unit tests for LifelogCloudExporter:
 * - Domestic TCL1-HMAC-SHA256 signing & credential pair resolution
 * - Header capture & merging (MethodChannel / ServerConfig / Manual override)
 * - Full mock cloud HTTP pipeline (calendar, v3/events, v2/events/{id}/full, journal/detail, diary/list)
 * - Markdown & ZIP archive generation (README.md, ALL_LIFELOG.md, days/*.md, raw_data.json)
 */
public final class TestLifelogCloudExporter {

    public static void main(String[] args) throws Exception {
        testSigningVectorAndPairs();
        testYearMonthChunking();
        testHeaderCaptureAndOverride();
        testEndToEndMockCloudExport();
        System.out.println("[PASS] All LifelogCloudExporter tests passed!");
    }

    private static void testSigningVectorAndPairs() throws Exception {
        // 1. Deterministic GET signing check
        String nonce = "0123456789abcdef0123456789abcdef";
        String ts = "1766480000";
        String uri = "/lifelog/api/v3/events";
        String query = "date=2026-12-23&timezone=Asia%2FShanghai";

        Map<String, String> hdrs = LifelogCloudExporter.signDomesticTcl1(
                "GET", uri, query, new byte[0],
                LifelogCloudExporter.PROD_APP_ID,
                LifelogCloudExporter.PROD_APP_SECRET,
                nonce, ts
        );

        String emptySha = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        String canonical = "GET\n" + uri + "\n" + query + "\n"
                + "xtcl-nonce:" + nonce + ";xtcl-timestamp:" + ts + ";\n" + emptySha;
        String stringToSign = "TCL1-HMAC-SHA256\n" + ts + "\n"
                + LifelogCloudExporter.sha256Base64(canonical.getBytes(StandardCharsets.UTF_8));
        String expectedSig = LifelogCloudExporter.hmacSha256Base64(
                LifelogCloudExporter.PROD_APP_SECRET.getBytes(StandardCharsets.UTF_8),
                stringToSign.getBytes(StandardCharsets.UTF_8)
        );
        String expectedAuth = "TCL1-HMAC-SHA256 Credential=" + LifelogCloudExporter.PROD_APP_ID
                + ",SignedHeaders=xtcl-nonce;xtcl-timestamp;,Signature=" + expectedSig;

        assertEq(nonce, hdrs.get("xtcl-nonce"), "nonce header");
        assertEq(ts, hdrs.get("xtcl-timestamp"), "timestamp header");
        assertEq(LifelogCloudExporter.PROD_APP_ID, hdrs.get("xtcl-app"), "prod appId");
        assertEq(expectedAuth, hdrs.get("xtcl-authorization"), "GET TCL1 authorization");

        // 2. POST body hash check
        byte[] postBody = "{\"startYearMonth\":\"2026-01\",\"endYearMonth\":\"2026-12\"}".getBytes(StandardCharsets.UTF_8);
        Map<String, String> postHdrs = LifelogCloudExporter.signDomesticTcl1(
                "POST", "/lifelog/api/v1/calendar", "", postBody,
                LifelogCloudExporter.NONPROD_APP_ID,
                LifelogCloudExporter.NONPROD_APP_SECRET,
                nonce, ts
        );
        assertTrue(postHdrs.get("xtcl-authorization").startsWith(
                "TCL1-HMAC-SHA256 Credential=" + LifelogCloudExporter.NONPROD_APP_ID), "nonprod appId prefix");
        assertTrue(!postHdrs.get("xtcl-authorization").equals(expectedAuth), "POST sig differs from GET");

        // 3. Signing pair resolution (prod vs non-prod host vs xtcl-app header)
        Map<String, String> hTest = new LinkedHashMap<>();
        hTest.put("xtcl-app", LifelogCloudExporter.NONPROD_APP_ID);
        LifelogCloudExporter.AuthSnapshot snapTest = new LifelogCloudExporter.AuthSnapshot(
                hTest, "https://xr-api-p.rayneo.cn", "", "", 0L, "test", false);
        assertEq(LifelogCloudExporter.NONPROD_APP_SECRET,
                LifelogCloudExporter.resolveSigningPair(snapTest).appSecret, "nonprod header wins");

        LifelogCloudExporter.AuthSnapshot snapPre = new LifelogCloudExporter.AuthSnapshot(
                new LinkedHashMap<String, String>(), "https://xr-api-pre.rayneo.cn", "", "", 0L, "test", false);
        assertEq(LifelogCloudExporter.NONPROD_APP_ID,
                LifelogCloudExporter.resolveSigningPair(snapPre).appId, "pre host resolves nonprod");

        LifelogCloudExporter.AuthSnapshot snapProd = new LifelogCloudExporter.AuthSnapshot(
                new LinkedHashMap<String, String>(), "https://xr-api-p.rayneo.cn", "", "", 0L, "test", false);
        assertEq(LifelogCloudExporter.PROD_APP_ID,
                LifelogCloudExporter.resolveSigningPair(snapProd).appId, "prod host resolves prod");
    }

    private static void testYearMonthChunking() {
        List<String[]> chunks = LifelogCloudExporter.splitYearMonthChunks("2024-01", "2026-12", 12);
        assertEq("3", String.valueOf(chunks.size()), "36 months splits into 3 chunks");
        assertEq("2024-01", chunks.get(0)[0], "chunk 0 start");
        assertEq("2024-12", chunks.get(0)[1], "chunk 0 end");
        assertEq("2025-01", chunks.get(1)[0], "chunk 1 start");
        assertEq("2025-12", chunks.get(1)[1], "chunk 1 end");
        assertEq("2026-01", chunks.get(2)[0], "chunk 2 start");
        assertEq("2026-12", chunks.get(2)[1], "chunk 2 end");
    }

    private static void testHeaderCaptureAndOverride() {
        Map<String, String> hdr1 = new LinkedHashMap<>();
        hdr1.put("xtcl-access-token", "tok_live_1234567890");
        hdr1.put("time-zone", "Asia/Shanghai");
        hdr1.put("device-id", "dev_001");
        LifelogCloudExporter.onServerHeadersSync(null, hdr1, "https://xr-api-p.rayneo.cn/");

        LifelogCloudExporter.AuthSnapshot s1 = LifelogCloudExporter.getAuthSnapshot(null);
        assertEq("tok_live_1234567890", s1.getAccessToken(), "captured token");
        assertEq("https://xr-api-p.rayneo.cn", s1.baseUrl, "trimmed trailing slash");
        assertEq("Asia/Shanghai", s1.getTimezone(), "captured timezone");

        // Incremental update without customUrl (passing Map as 2nd arg like MOD-12B) must keep baseUrl & token
        Map<String, String> hdr2 = new LinkedHashMap<>();
        hdr2.put("phone-model", "Xiaomi 17 Ultra");
        LifelogCloudExporter.onServerHeadersSync(null, hdr2, hdr2);

        LifelogCloudExporter.AuthSnapshot s2 = LifelogCloudExporter.getAuthSnapshot(null);
        assertEq("tok_live_1234567890", s2.getAccessToken(), "token preserved on incremental update");
        assertEq("https://xr-api-p.rayneo.cn", s2.baseUrl, "baseUrl preserved on incremental update");
        assertEq("Xiaomi 17 Ultra", s2.headers.get("phone-model"), "incremental header merged");

        // Manual override + clear
        LifelogCloudExporter.setManualOverride(null, "https://custom.example.com/", "manual_tok_999");
        LifelogCloudExporter.AuthSnapshot s3 = LifelogCloudExporter.getAuthSnapshot(null);
        assertEq("manual_tok_999", s3.getAccessToken(), "manual token override");
        assertEq("https://custom.example.com", s3.baseUrl, "manual baseUrl override");
        assertTrue(s3.usingManualOverride, "manual flag true");

        LifelogCloudExporter.setManualOverride(null, "", "");
        LifelogCloudExporter.AuthSnapshot s4 = LifelogCloudExporter.getAuthSnapshot(null);
        assertEq("tok_live_1234567890", s4.getAccessToken(), "reverted to live token");
        assertTrue(!s4.usingManualOverride, "manual flag cleared");

        // Verify ServerConfig path does not throw
        LifelogCloudExporter.captureFromServerConfig(null, new RayNeoServerConfig());
    }

    private static void testEndToEndMockCloudExport() throws Exception {
        final AtomicInteger verifiedSignedRequests = new AtomicInteger(0);
        final AtomicBoolean sawV2Fallback = new AtomicBoolean(false);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        String baseUrl = "http://127.0.0.1:" + port;

        // Helper verifying live TCL1-HMAC-SHA256 signature on every mock endpoint
        final java.util.function.BiFunction<HttpExchange, byte[], Boolean> verifySign = (ex, bodyBytes) -> {
            try {
                String tok = ex.getRequestHeaders().getFirst("xtcl-access-token");
                String nonce = ex.getRequestHeaders().getFirst("xtcl-nonce");
                String ts = ex.getRequestHeaders().getFirst("xtcl-timestamp");
                String appId = ex.getRequestHeaders().getFirst("xtcl-app");
                String authHdr = ex.getRequestHeaders().getFirst("xtcl-authorization");
                if (!"mock_tok_abc".equals(tok)) return false;
                if (nonce == null || ts == null || authHdr == null) return false;
                String rawQuery = ex.getRequestURI().getRawQuery();
                Map<String, String> recomputed = LifelogCloudExporter.signDomesticTcl1(
                        ex.getRequestMethod(),
                        ex.getRequestURI().getRawPath(),
                        rawQuery == null ? "" : rawQuery,
                        bodyBytes,
                        appId,
                        LifelogCloudExporter.PROD_APP_SECRET,
                        nonce,
                        ts
                );
                boolean match = authHdr.equals(recomputed.get("xtcl-authorization"));
                if (match) verifiedSignedRequests.incrementAndGet();
                return match;
            } catch (Throwable t) {
                t.printStackTrace();
                return false;
            }
        };

        server.createContext("/lifelog/api/v1/calendar", new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                byte[] reqBytes = readAllBytes(ex.getRequestBody());
                if (!verifySign.apply(ex, reqBytes)) {
                    sendJson(ex, 401, "{\"code\":401,\"msg\":\"bad sig\"}");
                    return;
                }
                String resp = "{\"code\":0,\"msg\":\"ok\",\"data\":{"
                        + "\"dailyLifelogList\":["
                        + "{\"localDate\":\"2026-12-22\",\"hasLog\":true,\"hasSummary\":true},"
                        + "{\"localDate\":\"2026-12-23\",\"hasLog\":true,\"hasSummary\":false}"
                        + "],"
                        + "\"daily_summary_list\":[{\"local_date\":\"2026-12-23\",\"has_summary\":true}]"
                        + "}}";
                sendJson(ex, 200, resp);
            }
        });

        server.createContext("/lifelog/api/v3/events", new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                if (!verifySign.apply(ex, new byte[0])) {
                    sendJson(ex, 401, "{\"code\":401,\"msg\":\"bad sig\"}");
                    return;
                }
                String q = ex.getRequestURI().getRawQuery();
                if (q != null && q.contains("2026-12-22")) {
                    // Simulate v3 404 on day 1 to exercise v2 fallback!
                    sendJson(ex, 404, "{\"code\":404,\"msg\":\"not found\"}");
                    return;
                }
                String resp = "{\"code\":0,\"data\":{\"events\":["
                        + "{\"id\":\"evt_23_1\",\"title\":\"产品评审会\",\"startTimeFormatted\":\"10:00\",\"endTimeFormatted\":\"10:35\"}"
                        + "]}}";
                sendJson(ex, 200, resp);
            }
        });

        server.createContext("/lifelog/api/v2/events", new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                if (!verifySign.apply(ex, new byte[0])) {
                    sendJson(ex, 401, "{\"code\":401,\"msg\":\"bad sig\"}");
                    return;
                }
                String path = ex.getRequestURI().getRawPath();
                if (path.endsWith("/full")) {
                    if (path.contains("evt_22_1")) {
                        String resp = "{\"code\":0,\"data\":{"
                                + "\"event\":{\"id\":\"evt_22_1\",\"title\":\"咖啡厅聊天\",\"category\":\"Conversation\","
                                + "\"startTimeFormatted\":\"14:00\",\"endTimeFormatted\":\"14:20\",\"audioLengthSeconds\":1200,"
                                + "\"location\":{\"poiName\":\"星巴克\",\"poiAddress\":\"中关村店\"},"
                                + "\"attendees\":[{\"name\":\"小明\"}],\"summaryContent\":\"讨论了眼镜导出功能。\"},"
                                + "\"transcriptionContents\":[{\"sourceType\":\"ASR\",\"clips\":["
                                + "{\"speakerType\":\"host\",\"startTime\":\"14:01\",\"content\":\"我们需要一键导出全部历史智记。\"},"
                                + "{\"speakerType\":\"guest\",\"speakerName\":\"小明\",\"startTime\":\"14:02\",\"content\":\"Markdown plus ZIP is best!\",\"translateContent\":\"Markdown 加 ZIP 最好用！\"}"
                                + "]}]"
                                + "}}";
                        sendJson(ex, 200, resp);
                        return;
                    }
                    String resp = "{\"code\":0,\"data\":{"
                            + "\"event\":{\"id\":\"evt_23_1\",\"title\":\"产品评审会\",\"startTimeFormatted\":\"10:00\",\"endTimeFormatted\":\"10:35\","
                            + "\"fromPoi\":{\"poiName\":\"家\"},\"toPoi\":{\"poiName\":\"公司\"},\"distanceMeters\":3500,\"travelMode\":\"地铁\","
                            + "\"summaryHtml\":\"<p>确定了 <b>方案 A</b> 上线计划。</p>\"},"
                            + "\"transcriptionContents\":[{\"clips\":[{\"speakerType\":\"host\",\"content\":\"今天完成智记全量导出。\"}]}]"
                            + "}}";
                    sendJson(ex, 200, resp);
                    return;
                }
                // /lifelog/api/v2/events fallback list for 2026-12-22
                sawV2Fallback.set(true);
                String resp = "{\"code\":0,\"data\":{\"events\":[{\"id\":\"evt_22_1\",\"title\":\"咖啡厅聊天\"}]}}";
                sendJson(ex, 200, resp);
            }
        });

        server.createContext("/lifelog/api/v1/journal/detail", new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                byte[] reqBytes = readAllBytes(ex.getRequestBody());
                if (!verifySign.apply(ex, reqBytes)) {
                    sendJson(ex, 401, "{\"code\":401,\"msg\":\"bad sig\"}");
                    return;
                }
                Map<String, Object> req = JsonMini.parseObject(new String(reqBytes, StandardCharsets.UTF_8));
                String date = JsonMini.getString(req, "journalDate");
                assertEq("daily", JsonMini.getString(req, "periodType"), "journal periodType");
                String resp = "{\"code\":0,\"data\":{"
                        + "\"id\":\"j_" + date + "\",\"title\":\"高效的一天\",\"periodStart\":\"" + date + "\","
                        + "\"sections\":[{\"title\":\"核心亮点\",\"blocks\":["
                        + "{\"blockType\":\"md\",\"contentPayload\":{\"md\":\"完成了 **智记导出** 方案设计。\"}},"
                        + "{\"blockType\":\"list\",\"contentPayload\":{\"items\":[{\"title\":\"待办\",\"content\":\"真机测试 APK\"}]}}"
                        + "]}]"
                        + "}}";
                sendJson(ex, 200, resp);
            }
        });

        server.createContext("/lifelog/api/v1/diary/list", new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                byte[] reqBytes = readAllBytes(ex.getRequestBody());
                if (!verifySign.apply(ex, reqBytes)) {
                    sendJson(ex, 401, "{\"code\":401,\"msg\":\"bad sig\"}");
                    return;
                }
                String resp = "{\"code\":0,\"data\":{\"page\":1,\"size\":50,\"total\":2,\"totalPages\":1,\"records\":["
                        + "{\"diaryId\":\"d_23\",\"diaryDate\":\"2026-12-23\",\"title\":\"小雷观察日记\",\"summary\":\"主人今天写了很多代码\",\"content\":\"今天主人用眼镜完成了全量智记导出，超开心！\"},"
                        + "{\"diaryId\":\"d_old\",\"diaryDate\":\"2025-01-01\",\"title\":\"很久以前\",\"content\":\"不在所选范围内\"}"
                        + "]}}";
                sendJson(ex, 200, resp);
            }
        });

        server.start();
        try {
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("xtcl-access-token", "mock_tok_abc");
            headers.put("time-zone", "Asia/Shanghai");
            LifelogCloudExporter.AuthSnapshot auth = new LifelogCloudExporter.AuthSnapshot(
                    headers, baseUrl, "", "", System.currentTimeMillis(), "MockTest", false);

            // 1. Connectivity probe
            LifelogCloudExporter.ProbeResult probe =
                    LifelogCloudExporter.probeConnectionAndScan(auth, new AtomicBoolean(false));
            assertTrue(probe.ok, "probe ok: " + probe.message);
            assertEq("2", String.valueOf(probe.totalRecordDays), "probe found 2 days");
            assertEq("2026-12-22", probe.earliestDate, "earliest date");
            assertEq("2026-12-23", probe.latestDate, "latest date");

            // 2. Full export for 2026-12-22 .. 2026-12-23
            LifelogCloudExporter.ExportOptions opts = new LifelogCloudExporter.ExportOptions();
            opts.startDate = "2026-12-22";
            opts.endDate = "2026-12-23";
            opts.includeEvents = true;
            opts.includeDailyJournal = true;
            opts.includeDiaries = true;
            opts.includeRawJson = true;

            LifelogCloudExporter.ExportResult res = LifelogCloudExporter.runExport(
                    null, auth, opts, new AtomicBoolean(false), null);

            assertTrue(res.ok, "export ok: " + res.errorMessage);
            assertTrue(sawV2Fallback.get(), "v2 events fallback triggered on 404");
            assertTrue(verifiedSignedRequests.get() >= 10, "all signed requests verified, got " + verifiedSignedRequests.get());
            assertEq("2", String.valueOf(res.exportedDays), "2 exported days");
            assertEq("2", String.valueOf(res.totalEvents), "2 total events");
            assertEq("3", String.valueOf(res.totalClips), "3 total transcript clips");
            assertEq("2", String.valueOf(res.totalJournals), "2 daily journals");
            assertEq("1", String.valueOf(res.totalDiaries), "1 matched diary in range");

            String md = res.mergedMarkdown;
            assertTrue(md.contains("# 2026-12-22"), "day 22 header");
            assertTrue(md.contains("# 2026-12-23"), "day 23 header");
            assertTrue(md.contains("星巴克 (中关村店)"), "POI formatted");
            assertTrue(md.contains("家 → 公司 (3.5 km) · 地铁"), "route formatted");
            assertTrue(md.contains("我们需要一键导出全部历史智记。"), "host transcript");
            assertTrue(md.contains("> 译：Markdown 加 ZIP 最好用！"), "translation clip");
            assertTrue(md.contains("完成了 **智记导出** 方案设计。"), "journal markdown block");
            assertTrue(md.contains("小雷观察日记"), "diary included");
            assertTrue(!md.contains("不在所选范围内"), "out-of-range diary filtered out");

            // 3. Verify ZIP builder contains README.md, ALL_LIFELOG.md, days/*.md, raw_data.json
            List<LifelogCloudExporter.DayBundle> dummyBundles = new ArrayList<>();
            LifelogCloudExporter.DayBundle db = new LifelogCloudExporter.DayBundle("2026-12-23");
            LifelogCloudExporter.EventRecord er = new LifelogCloudExporter.EventRecord();
            er.eventId = "evt_23_1";
            er.title = "产品评审会";
            db.events.add(er);
            dummyBundles.add(db);
            byte[] zipBytes = LifelogCloudExporter.buildZipArchiveBytes(
                    dummyBundles, md, "2026-12-22_to_2026-12-23", "Asia/Shanghai", true, res);

            List<String> entries = new ArrayList<>();
            try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
                ZipEntry ze;
                while ((ze = zis.getNextEntry()) != null) {
                    entries.add(ze.getName());
                }
            }
            assertTrue(entries.contains("README.md"), "zip has README.md");
            assertTrue(entries.contains("ALL_LIFELOG.md"), "zip has ALL_LIFELOG.md");
            assertTrue(entries.contains("days/2026-12-23.md"), "zip has per-day md");
            assertTrue(entries.contains("raw_data.json"), "zip has raw_data.json");
        } finally {
            server.stop(0);
        }
    }

    private static byte[] readAllBytes(InputStream is) throws IOException {
        if (is == null) return new byte[0];
        java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        int n;
        while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
        return baos.toByteArray();
    }

    private static void sendJson(HttpExchange ex, int code, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void assertEq(String expected, String actual, String msg) {
        if ((expected == null && actual != null) || (expected != null && !expected.equals(actual))) {
            throw new AssertionError(msg + ": expected=[" + expected + "] actual=[" + actual + "]");
        }
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("Assertion failed: " + msg);
        }
    }
}
