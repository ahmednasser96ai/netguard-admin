package com.netguard.admin;

import android.util.Base64;

import org.json.JSONObject;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;

/**
 * Direct authenticated driver for ZTE ZXHN H188A / H168N / H288A / F670L Lua web UI
 * (commonly used by WE / Vodafone Egypt on https://192.168.1.1).
 *
 * Uses legitimate router owner credentials only. Never guesses passwords or bypasses auth.
 */
public class ZteH188aDriver implements RouterDriver {
    // Public RSA-2048 key embedded in ZTE's web UI JS (JSEncrypt) for the Check request header.
    private static final String ZTE_PUBKEY_B64 =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAodPTerkUVCYmv28SOfRV" +
        "7UKHVujx/HjCUTAWy9l0L5H0JV0LfDudTdMNPEKloZsNam3YrtEnq6jqMLJV4ASb" +
        "1d6axmIgJ636wyTUS99gj4BKs6bQSTUSE8h/QkUYv4gEIt3saMS0pZpd90y6+B/9" +
        "hZxZE/RKU8e+zgRqp1/762TB7vcjtjOwXRDEL0w71Jk9i8VUQ59MR1Uj5E8X3WIc" +
        "fYSK5RWBkMhfaTRM6ozS9Bqhi40xlSOb3GBxCmliCifOJNLoO9kFoWgAIw5hkSIb" +
        "GH+4Csop9Uy8VvmmB+B3ubFLN35qIa5OG5+SDXn4L7FeAA5lRiGxRi8tsWrtew8w" +
        "nwIDAQAB";

    private static final Pattern INSTANCE_RE = Pattern.compile("<Instance>(.*?)</Instance>", Pattern.DOTALL);
    private static final Pattern PAIR_RE = Pattern.compile(
        "<ParaName>\\s*([^<]*?)\\s*</ParaName>\\s*<ParaValue(?:\\s*/>|>([^<]*?)</ParaValue>)",
        Pattern.DOTALL
    );
    private static final Pattern ERR_STR_RE = Pattern.compile("<IF_ERRORSTR>\\s*([^<]*)\\s*</IF_ERRORSTR>", Pattern.CASE_INSENSITIVE);
    private static final Pattern ERR_ID_RE = Pattern.compile("<IF_ERRORID>\\s*([^<]*)\\s*</IF_ERRORID>", Pattern.CASE_INSENSITIVE);
    private static final Pattern TOKEN_XML_RE = Pattern.compile("<ajax_response_xml_root>\\s*([^<]*)\\s*</ajax_response_xml_root>", Pattern.CASE_INSENSITIVE);
    private static final Pattern DIGITS_XML_RE = Pattern.compile(">(\\d+)<");
    private static final Pattern TMP_TOK_RE = Pattern.compile("_sessionTmpToken\\s*=\\s*[\"']([^\"']*)[\"']");
    private static final Pattern SESS_TOK_HTML_RE = Pattern.compile("session_token[\"']?\\s*[:=]\\s*[\"']([^\"']+)[\"']");
    private static final Pattern HEX_ESC_RE = Pattern.compile("\\\\x([0-9a-fA-F]{2})");
    private static final Pattern TITLE_RE = Pattern.compile("<title[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern PEM_RE = Pattern.compile("(-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----)", Pattern.DOTALL);
    private static final Pattern TAG_HINT_RE = Pattern.compile("_tag=([a-zA-Z0-9_.\\-]+)");
    private static final Pattern TAKEN_RE = Pattern.compile("preempt_sessid|is configuring the device|another user", Pattern.CASE_INSENSITIVE);

    @Override public String getId() { return "zte_h188a"; }
    @Override public String getDisplayName() { return "ZTE ZXHN H188A / H168N / H288A"; }
    @Override public boolean supportsDirectDevices() { return true; }
    @Override public boolean supportsBlock() { return true; }
    @Override public boolean supportsSpeedLimit() { return false; }
    @Override public boolean supportsReboot() { return true; }

    private static String sha256Hex(String s) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] dig = md.digest(s.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : dig) sb.append(String.format(Locale.US, "%02x", b));
        return sb.toString();
    }

    private static String buildCheckHeader(String postData, String customPem) {
        try {
            String b64 = ZTE_PUBKEY_B64;
            if (customPem != null && customPem.contains("BEGIN PUBLIC KEY")) {
                String stripped = customPem
                    .replace("-----BEGIN PUBLIC KEY-----", "")
                    .replace("-----END PUBLIC KEY-----", "")
                    .replace("\\n", "")
                    .replaceAll("\\s+", "");
                if (!stripped.isEmpty()) b64 = stripped;
            }
            String digestHex = sha256Hex(postData);
            byte[] der = Base64.decode(b64, Base64.DEFAULT);
            PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
            Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            c.init(Cipher.ENCRYPT_MODE, pub);
            byte[] enc = c.doFinal(digestHex.getBytes(StandardCharsets.UTF_8));
            return Base64.encodeToString(enc, Base64.NO_WRAP);
        } catch (Exception e) {
            return "";
        }
    }

    private static String unescapeHex(String input) {
        if (input == null || !input.contains("\\x")) return input == null ? "" : input;
        Matcher m = HEX_ESC_RE.matcher(input);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(m.group(1), 16))));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** Matches JS encodeURIComponent() used by ZTE web UI forms. */
    private static String encUri(String v) throws Exception {
        return URLEncoder.encode(v == null ? "" : v, "UTF-8")
            .replace("+", "%20")
            .replace("%21", "!")
            .replace("%27", "'")
            .replace("%28", "(")
            .replace("%29", ")")
            .replace("%7E", "~");
    }

    private static String buildFormBody(Map<String, String> fields, String sessionTmpToken, boolean rawToken) throws Exception {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : fields.entrySet()) {
            if (sb.length() > 0) sb.append('&');
            sb.append(encUri(e.getKey())).append('=').append(encUri(e.getValue()));
        }
        if (sessionTmpToken != null && !sessionTmpToken.isEmpty()) {
            if (sb.length() > 0) sb.append('&');
            sb.append("_sessionTOKEN=").append(rawToken ? sessionTmpToken : encUri(sessionTmpToken));
        }
        return sb.toString();
    }

    private static String extract(Pattern p, String text) {
        if (text == null) return "";
        Matcher m = p.matcher(text);
        return m.find() ? m.group(1).trim() : "";
    }

    /** Returns the LAST _sessionTmpToken assignment (ZTE pages reassign it several times). */
    private static String extractTmpToken(String html) {
        if (html == null || html.isEmpty()) return "";
        Matcher m = TMP_TOK_RE.matcher(html);
        String last = "";
        while (m.find()) {
            String v = m.group(1);
            if (v != null && !v.isEmpty()) last = v;
        }
        if (!last.isEmpty()) return unescapeHex(last);
        String t = extract(SESS_TOK_HTML_RE, html);
        return t.isEmpty() ? "" : unescapeHex(t);
    }

    private static String extractPem(String html) {
        if (html == null || html.isEmpty()) return "";
        String pem = extract(PEM_RE, html);
        return pem.isEmpty() ? "" : pem.replace("\\n", "\n");
    }

    /** Matches only the XML error envelope, never JS code that merely mentions SessionTimeout. */
    private static boolean isSessionTimeout(String body) {
        if (body == null) return false;
        String err = extract(ERR_STR_RE, body).replaceAll("\\s+", "");
        return "SessionTimeout".equalsIgnoreCase(err);
    }

    private static boolean isRedirectStub(String body) {
        if (body == null) return false;
        String t = body.trim();
        return t.length() < 160 && t.toLowerCase(Locale.US).contains("location") && t.contains("/");
    }

    private static String xmlError(String xml) {
        if (xml == null || xml.trim().isEmpty()) return "Empty";
        if (xml.contains("Frm_Username") || xml.contains("Frm_Password")) return "LoginForm";
        if (isRedirectStub(xml)) return "RedirectStub";
        String errStr = extract(ERR_STR_RE, xml);
        String errId = extract(ERR_ID_RE, xml);
        if (!errId.isEmpty() && !"0".equals(errId)) return errStr.isEmpty() ? ("Error " + errId) : errStr;
        if (!errStr.isEmpty()
            && !"SUCC".equalsIgnoreCase(errStr)
            && !"SUCCESS".equalsIgnoreCase(errStr)
            && !"OK".equalsIgnoreCase(errStr)) {
            return errStr;
        }
        return "";
    }

    private static Map<String, String> ajaxHeaders(String baseUrl) {
        Map<String, String> h = new HashMap<>();
        h.put("Referer", baseUrl + "/");
        h.put("Origin", baseUrl);
        return h;
    }

    private static Map<String, String> pageHeaders(String baseUrl) {
        Map<String, String> h = new HashMap<>();
        h.put("Referer", baseUrl + "/");
        h.put("X-Requested-With", "");
        return h;
    }

    private static String normalizeMac(String mac) {
        return mac == null ? "" : mac.trim().replace("-", ":").toUpperCase(Locale.US);
    }

    private static String getIgnoreCase(Map<String, String> row, String... keys) {
        for (String k : keys) {
            if (row.containsKey(k)) {
                String v = row.get(k);
                if (v != null && !v.isEmpty()) return v;
            }
            for (Map.Entry<String, String> e : row.entrySet()) {
                if (e.getKey().equalsIgnoreCase(k) && e.getValue() != null && !e.getValue().isEmpty()) {
                    return e.getValue();
                }
            }
        }
        return "";
    }

    private static String extractRuleMac(Map<String, String> row) {
        return normalizeMac(getIgnoreCase(row, "MACAddress", "SrcMacAddr", "SrcMACAddr", "MacAddr", "MACAddr"));
    }

    private static class SessionCtx {
        LanHttpClient http;
        String baseUrl;
        String model = "ZTE ZXHN";
        String loginSessToken = "";
        String tmpToken = "";
        String customPem = "";
        boolean loggedIn = false;
        boolean verified = false;
        int loginNeedRefresh = -1;
        String loginErrType = "";
        List<String> j3Keys = new ArrayList<>();
        boolean postHadSessToken = false;
        String homeHtml = "";
        boolean homeHasLoginForm = false;
        boolean homeHasPreempt = false;
        String lastProbeSummary = "";
        long guid = System.currentTimeMillis();

        String nextGuid() {
            guid += 1;
            return String.valueOf(guid);
        }

        String writeToken() {
            return !tmpToken.isEmpty() ? tmpToken : loginSessToken;
        }
    }

    private void capturePageMetadata(SessionCtx ctx, String html) {
        if (html == null || html.isEmpty()) return;
        String title = extract(TITLE_RE, html).replaceAll("\\s+", " ").trim();
        if (!title.isEmpty() && title.length() < 48 && !title.equalsIgnoreCase("login")) {
            ctx.model = title;
        }
        String tok = extractTmpToken(html);
        if (!tok.isEmpty()) ctx.tmpToken = tok;
        String pem = extractPem(html);
        if (!pem.isEmpty()) ctx.customPem = pem;
    }

    private String safeBaseFromUrl(String finalUrl, String fallback) {
        try {
            java.net.URL u = new java.net.URL(finalUrl);
            int port = u.getPort();
            String p = (port > 0 && port != u.getDefaultPort()) ? (":" + port) : "";
            return u.getProtocol() + "://" + u.getHost() + p;
        } catch (Exception e) {
            return fallback;
        }
    }

    private SessionCtx openAndLogin(RouterModels.RouterCredentials creds, RouterModels.RouterResult failOut, boolean allowUnverified) {
        if (creds.password == null || creds.password.isEmpty()) {
            failOut.ok = false;
            failOut.message = "Enter router admin password first.";
            return null;
        }
        String raw = (creds.baseUrl == null || creds.baseUrl.isEmpty()) ? "https://192.168.1.1" : creds.baseUrl.replaceAll("/+$", "");
        String[] candidates = raw.startsWith("https://")
            ? new String[]{raw, raw.replace("https://", "http://")}
            : new String[]{raw, raw.replace("http://", "https://")};

        String lastErr = "Cannot connect to ZTE router.";
        for (String candidate : candidates) {
            try {
                SessionCtx ctx = new SessionCtx();
                ctx.http = new LanHttpClient(creds.trustLocalCert);
                ctx.baseUrl = candidate;
                ctx.http.putCookie("_TESTCOOKIESUPPORT", "1");

                // Step 0: Landing GET / (non-AJAX, like a browser) to seed SID cookie
                try {
                    LanHttpClient.Response r0 = ctx.http.get(ctx.baseUrl + "/", pageHeaders(ctx.baseUrl), 5000);
                    if (r0.finalUrl != null && !r0.finalUrl.isEmpty()) {
                        ctx.baseUrl = safeBaseFromUrl(r0.finalUrl, ctx.baseUrl);
                    }
                    capturePageMetadata(ctx, r0.body);
                } catch (Exception e0) {
                    lastErr = e0.getMessage() != null ? e0.getMessage() : e0.getClass().getSimpleName();
                    continue;
                }

                Map<String, String> hdr = ajaxHeaders(ctx.baseUrl);

                // Step 1: GET login_entry for sess_token
                LanHttpClient.Response r1 = ctx.http.get(
                    ctx.baseUrl + "/?_type=loginData&_tag=login_entry&_=" + ctx.nextGuid(),
                    hdr, 6000
                );
                if (r1.code != 200 || !r1.body.trim().startsWith("{")) {
                    lastErr = "HTTP " + r1.code + " on " + ctx.baseUrl + " (not ZTE Lua login_entry)";
                    continue;
                }
                JSONObject j1 = new JSONObject(r1.body);
                int lockTime = j1.optInt("lockingTime", 0);
                if (lockTime > 0) {
                    failOut.ok = false;
                    failOut.message = "Router is locked for " + lockTime + "s after wrong login attempts.";
                    return null;
                }
                String prompt1 = j1.optString("promptMsg", "").trim();
                if (!prompt1.isEmpty() && !"null".equalsIgnoreCase(prompt1)) {
                    failOut.ok = false;
                    failOut.message = "Router message: " + prompt1;
                    return null;
                }
                String sessTok = unescapeHex(j1.optString("sess_token", ""));
                if (sessTok.isEmpty()) {
                    lastErr = "Missing sess_token on " + ctx.baseUrl;
                    continue;
                }
                ctx.loginSessToken = sessTok;

                // Step 2: GET login_token challenge
                LanHttpClient.Response r2 = ctx.http.get(
                    ctx.baseUrl + "/?_type=loginData&_tag=login_token&_=" + ctx.nextGuid(),
                    hdr, 6000
                );
                String loginTok = extract(TOKEN_XML_RE, r2.body);
                if (loginTok.isEmpty()) loginTok = extract(DIGITS_XML_RE, r2.body);
                if (loginTok.isEmpty()) {
                    lastErr = "Empty login_token from router.";
                    continue;
                }

                // Step 3: POST login_entry with SHA256(password + login_token)
                String pwHash = sha256Hex(creds.password + loginTok);
                Map<String, String> loginFields = new LinkedHashMap<>();
                loginFields.put("action", "login");
                loginFields.put("Username", creds.username == null ? "admin" : creds.username);
                loginFields.put("Password", pwHash);
                String post = buildFormBody(loginFields, sessTok, false);
                LanHttpClient.Response r3 = ctx.http.postForm(
                    ctx.baseUrl + "/?_type=loginData&_tag=login_entry",
                    post, hdr, 7000
                );
                if (r3.body == null || !r3.body.trim().startsWith("{")) {
                    lastErr = "Unexpected login response (HTTP " + r3.code + ")";
                    continue;
                }
                JSONObject j3 = new JSONObject(r3.body);
                Iterator<String> it = j3.keys();
                while (it.hasNext()) ctx.j3Keys.add(it.next());
                Collections.sort(ctx.j3Keys);

                int lock3 = j3.optInt("lockingTime", 0);
                String errMsg = j3.optString("loginErrMsg", "").trim();
                String prompt3 = j3.optString("promptMsg", "").trim();
                ctx.loginErrType = j3.optString("loginErrType", "");
                if ("null".equalsIgnoreCase(errMsg)) errMsg = "";
                if ("null".equalsIgnoreCase(prompt3)) prompt3 = "";
                if ("null".equalsIgnoreCase(ctx.loginErrType)) ctx.loginErrType = "";

                if (lock3 != 0) {
                    failOut.ok = false;
                    failOut.message = "Router login locked (" + lock3 + "s): " + errMsg;
                    return null;
                }
                if (!errMsg.isEmpty()) {
                    failOut.ok = false;
                    String low = errMsg.toLowerCase(Locale.US);
                    if (low.contains("another user")) {
                        failOut.message = "Another admin session is open on the router. Close the router web tab / wait 1 min and retry.";
                    } else if (low.contains("password") || low.contains("username") || low.contains("error")) {
                        failOut.message = "Router rejected login: " + errMsg;
                    } else {
                        failOut.message = "ZTE login error: " + errMsg;
                    }
                    return null;
                }
                if (!prompt3.isEmpty()) {
                    failOut.ok = false;
                    failOut.message = "Router login prompt: " + prompt3;
                    return null;
                }

                String postSess = unescapeHex(j3.optString("sess_token", ""));
                if (!postSess.isEmpty()) {
                    ctx.loginSessToken = postSess;
                    ctx.postHadSessToken = true;
                }
                Object lnr = j3.opt("login_need_refresh");
                if (lnr instanceof Boolean) ctx.loginNeedRefresh = ((Boolean) lnr) ? 1 : 0;
                else if (lnr instanceof Number) ctx.loginNeedRefresh = ((Number) lnr).intValue();

                ctx.loggedIn = true;

                // Step 4: Reload GET / (non-AJAX, like a browser) to refresh authenticated SID + _sessionTmpToken
                try {
                    LanHttpClient.Response rHome = ctx.http.get(ctx.baseUrl + "/", pageHeaders(ctx.baseUrl), 6000);
                    ctx.homeHtml = rHome.body == null ? "" : rHome.body;
                    ctx.homeHasLoginForm = ctx.homeHtml.contains("Frm_Username");
                    ctx.homeHasPreempt = TAKEN_RE.matcher(ctx.homeHtml).find();
                    capturePageMetadata(ctx, ctx.homeHtml);
                } catch (Exception ignored) {}

                if (ctx.homeHasPreempt && !allowUnverified) {
                    safeLogout(ctx);
                    failOut.ok = false;
                    failOut.message = "Another admin session is currently active on the router. Close the router web tab / wait 60s and retry.";
                    return null;
                }

                ctx.verified = verifyLuaSession(ctx);
                if (!ctx.verified && !allowUnverified) {
                    String summary = "ZTE session not accepted. "
                        + (ctx.homeHasLoginForm ? "Router returned login page after POST (check password/session). " : "")
                        + "[refresh=" + ctx.loginNeedRefresh
                        + ", errType=" + ctx.loginErrType
                        + ", form=" + ctx.homeHasLoginForm
                        + ", preempt=" + ctx.homeHasPreempt
                        + ", postTok=" + ctx.postHadSessToken
                        + ", tmpTokLen=" + ctx.tmpToken.length()
                        + ", cookies=" + ctx.http.getCookieNames()
                        + ", probe=" + ctx.lastProbeSummary + "]";
                    safeLogout(ctx);
                    failOut.ok = false;
                    failOut.message = summary;
                    return null;
                }
                return ctx;
            } catch (Exception e) {
                lastErr = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            }
        }
        failOut.ok = false;
        failOut.message = "ZTE login failed: " + lastErr;
        return null;
    }

    private void safeLogout(SessionCtx ctx) {
        if (ctx == null || !ctx.loggedIn) return;
        try {
            ctx.http.postForm(
                ctx.baseUrl + "/?_type=loginData&_tag=logout_entry",
                "IF_LogOff=1",
                ajaxHeaders(ctx.baseUrl),
                3000
            );
        } catch (Exception ignored) {}
        ctx.loggedIn = false;
    }

    /** Calls menuView with or without &Menu3Location=0 and updates _sessionTmpToken. */
    private LanHttpClient.Response openView(SessionCtx ctx, String viewTag, boolean withMenu3) {
        try {
            String url = ctx.baseUrl + "/?_type=menuView&_tag=" + encUri(viewTag)
                + (withMenu3 ? "&Menu3Location=0" : "")
                + "&_=" + ctx.nextGuid();
            LanHttpClient.Response r = ctx.http.get(url, ajaxHeaders(ctx.baseUrl), 5000);
            if (r.code == 200 && r.body != null && !isSessionTimeout(r.body) && !r.body.contains("Frm_Username")) {
                capturePageMetadata(ctx, r.body);
            }
            return r;
        } catch (Exception e) {
            return null;
        }
    }

    private String preloadViews(SessionCtx ctx, String... viewTags) {
        for (String tag : viewTags) {
            openView(ctx, tag, true);
        }
        return ctx.writeToken();
    }

    private void refreshWriteToken(SessionCtx ctx) {
        try {
            LanHttpClient.Response r = ctx.http.get(ctx.baseUrl + "/", pageHeaders(ctx.baseUrl), 5000);
            if (r.code == 200 && r.body != null && !isSessionTimeout(r.body)) {
                capturePageMetadata(ctx, r.body);
            }
        } catch (Exception ignored) {}
    }

    private LanHttpClient.Response fetchMenuData(SessionCtx ctx, String tag, boolean withCacheBuster) throws Exception {
        String url = ctx.baseUrl + "/?_type=menuData&_tag=" + tag + (withCacheBuster ? ("&_=" + ctx.nextGuid()) : "");
        return ctx.http.get(url, ajaxHeaders(ctx.baseUrl), 6000);
    }

    private boolean isValidLuaXml(LanHttpClient.Response r) {
        if (r == null || r.code != 200 || r.body == null) return false;
        String b = r.body;
        if (isSessionTimeout(b) || b.contains("Frm_Username") || b.contains("login_token") || isRedirectStub(b)) return false;
        if (!(b.contains("<ParaName>") || b.contains("<Instance>") || b.contains("<OBJ_") || b.contains("<ID_"))) return false;
        return xmlError(b).isEmpty();
    }

    /**
     * Tries three real-world ZTE H188A patterns cleanly (without blindly calling nonexistent views
     * that can reset session state on strict WE firmware).
     */
    private boolean verifyLuaSession(SessionCtx ctx) {
        List<String> notes = new ArrayList<>();

        // Pattern A: exact WE H188A flow (maymang/zte-h188a-router-controller)
        openView(ctx, "homePage", false);
        try {
            LanHttpClient.Response r = fetchMenuData(ctx, "wlan_homepage_lua.lua&InstNum=50", false);
            if (isValidLuaXml(r)) return true;
            notes.add("hp50:" + r.code + "/" + xmlError(r.body));
        } catch (Exception e) { notes.add("hp50:EXC"); }

        // Pattern B: direct menuData without menuView (netpulse flow)
        for (String tag : new String[]{"devmgr_statusmgr_lua.lua", "accessdev_landev_lua.lua", "accessdev_landevs_lua.lua"}) {
            try {
                LanHttpClient.Response r = fetchMenuData(ctx, tag, true);
                if (isValidLuaXml(r)) return true;
                notes.add(tag.replace("_lua.lua", "") + ":" + r.code + "/" + xmlError(r.body));
            } catch (Exception e) { notes.add(tag.replace("_lua.lua", "") + ":EXC"); }
        }

        // Pattern C: localNetStatus&Menu3Location=0 warmup (H288A/F670L flow)
        openView(ctx, "localNetStatus", true);
        for (String tag : new String[]{"accessdev_ssiddev_lua.lua", "accessdev_landevs_lua.lua", "wlan_client_stat_lua.lua"}) {
            try {
                LanHttpClient.Response r = fetchMenuData(ctx, tag, true);
                if (isValidLuaXml(r)) return true;
                notes.add("lns_" + tag.replace("_lua.lua", "") + ":" + r.code + "/" + xmlError(r.body));
            } catch (Exception e) { notes.add("lns:EXC"); }
        }

        ctx.lastProbeSummary = String.join(",", notes);
        return false;
    }

    private List<Map<String, String>> parseInstances(String xml) {
        List<Map<String, String>> out = new ArrayList<>();
        if (xml == null || xml.isEmpty()) return out;
        Matcher im = INSTANCE_RE.matcher(xml);
        while (im.find()) {
            String block = im.group(1);
            Map<String, String> row = new LinkedHashMap<>();
            Matcher pm = PAIR_RE.matcher(block);
            while (pm.find()) {
                String k = pm.group(1) == null ? "" : pm.group(1).trim();
                String v = pm.group(2) == null ? "" : pm.group(2).trim();
                if (!k.isEmpty()) row.put(k, v);
            }
            if (!row.isEmpty()) out.add(row);
        }
        return out;
    }

    private static class BlockedEntry {
        RouterModels.RouterDevice device;
        String endpoint;
        Map<String, String> rawRow;
    }

    private List<BlockedEntry> fetchAllBlocked(SessionCtx ctx) {
        List<BlockedEntry> out = new ArrayList<>();
        Set<String> seenKey = new LinkedHashSet<>();

        // 1) localnet_macfilter_lua.lua (H188A/H168N/F670L netpulse endpoint)
        try {
            openView(ctx, "localNetStatus", true);
            LanHttpClient.Response r = fetchMenuData(ctx, "localnet_macfilter_lua.lua", true);
            if (isValidLuaXml(r)) {
                for (Map<String, String> row : parseInstances(r.body)) {
                    String mac = extractRuleMac(row);
                    if (mac.isEmpty() || "00:00:00:00:00:00".equals(mac)) continue;
                    RouterModels.RouterDevice d = new RouterModels.RouterDevice();
                    d.mac = mac;
                    d.name = getIgnoreCase(row, "Name", "Alias");
                    if (d.name.isEmpty()) d.name = "Blocked (" + mac.substring(Math.max(0, mac.length() - 5)) + ")";
                    d.band = "MAC Filter";
                    d.blocked = true;
                    d.active = false;
                    d.ruleId = getIgnoreCase(row, "_InstID");
                    BlockedEntry be = new BlockedEntry();
                    be.device = d;
                    be.endpoint = "localnet_macfilter_lua.lua";
                    be.rawRow = row;
                    out.add(be);
                    seenKey.add(be.endpoint + ":" + mac);
                }
            }
        } catch (Exception ignored) {}

        // 2) Firewall MAC filter v3 (blocks internet for Wi-Fi & LAN)
        openView(ctx, "filterCriteria", true);
        try {
            LanHttpClient.Response r = fetchMenuData(ctx, "firewall_macfilterv3_lua.lua", true);
            if (isValidLuaXml(r)) {
                for (Map<String, String> row : parseInstances(r.body)) {
                    String mac = extractRuleMac(row);
                    if (mac.isEmpty() || "00:00:00:00:00:00".equals(mac)) continue;
                    RouterModels.RouterDevice d = new RouterModels.RouterDevice();
                    d.mac = mac;
                    d.name = getIgnoreCase(row, "Name", "Alias");
                    if (d.name.isEmpty()) d.name = "Blocked (" + mac.substring(Math.max(0, mac.length() - 5)) + ")";
                    d.band = "Firewall Block";
                    d.blocked = true;
                    d.active = false;
                    d.ruleId = getIgnoreCase(row, "_InstID");
                    BlockedEntry be = new BlockedEntry();
                    be.device = d;
                    be.endpoint = "firewall_macfilterv3_lua.lua";
                    be.rawRow = row;
                    out.add(be);
                    seenKey.add(be.endpoint + ":" + mac);
                }
            }
        } catch (Exception ignored) {}

        // 3) WLAN ACL rule list (blocks Wi-Fi)
        openView(ctx, "wlanAdvanced", true);
        try {
            LanHttpClient.Response rp = fetchMenuData(ctx, "wlan_macfilteraclpolicy_lua.lua", true);
            boolean allowMode = false;
            if (isValidLuaXml(rp)) {
                for (Map<String, String> p : parseInstances(rp.body)) {
                    if ("Allow".equalsIgnoreCase(getIgnoreCase(p, "ACLPolicy"))) allowMode = true;
                }
            }
            if (!allowMode) {
                LanHttpClient.Response r = fetchMenuData(ctx, "wlan_macfilterrule_lua.lua", true);
                if (isValidLuaXml(r)) {
                    for (Map<String, String> row : parseInstances(r.body)) {
                        String mac = extractRuleMac(row);
                        if (mac.isEmpty() || "00:00:00:00:00:00".equals(mac)) continue;
                        String k = "wlan_macfilterrule_lua.lua:" + mac;
                        if (seenKey.contains(k)) continue;
                        RouterModels.RouterDevice d = new RouterModels.RouterDevice();
                        d.mac = mac;
                        d.name = getIgnoreCase(row, "Name", "Alias");
                        if (d.name.isEmpty()) d.name = "Blocked (" + mac.substring(Math.max(0, mac.length() - 5)) + ")";
                        d.band = "Wi-Fi ACL";
                        d.blocked = true;
                        d.active = false;
                        d.ruleId = getIgnoreCase(row, "_InstID");
                        BlockedEntry be = new BlockedEntry();
                        be.device = d;
                        be.endpoint = "wlan_macfilterrule_lua.lua";
                        be.rawRow = row;
                        out.add(be);
                        seenKey.add(k);
                    }
                }
            }
        } catch (Exception ignored) {}

        // 4) Legacy Lua MAC filter endpoints
        preloadViews(ctx, "wlanMacFilter", "macFilter", "wlanSecurity");
        for (String tag : new String[]{"wlan_macfilter_lua.lua", "firewall_macfilter_lua.lua", "accessdev_macfilter_lua.lua"}) {
            try {
                LanHttpClient.Response r = fetchMenuData(ctx, tag, true);
                if (!isValidLuaXml(r)) continue;
                for (Map<String, String> row : parseInstances(r.body)) {
                    String mac = extractRuleMac(row);
                    if (mac.isEmpty() || "00:00:00:00:00:00".equals(mac)) continue;
                    String k = tag + ":" + mac;
                    if (seenKey.contains(k)) continue;
                    RouterModels.RouterDevice d = new RouterModels.RouterDevice();
                    d.mac = mac;
                    d.name = getIgnoreCase(row, "Name", "Alias");
                    if (d.name.isEmpty()) d.name = "Blocked (" + mac.substring(Math.max(0, mac.length() - 5)) + ")";
                    d.band = "MAC Filter";
                    d.blocked = true;
                    d.active = false;
                    d.ruleId = getIgnoreCase(row, "_InstID");
                    BlockedEntry be = new BlockedEntry();
                    be.device = d;
                    be.endpoint = tag;
                    be.rawRow = row;
                    out.add(be);
                    seenKey.add(k);
                }
            } catch (Exception ignored) {}
        }
        return out;
    }

    @Override
    public RouterModels.RouterResult testAndSync(RouterModels.RouterCredentials creds) {
        RouterModels.RouterResult res = new RouterModels.RouterResult();
        res.driverId = getId();
        SessionCtx ctx = openAndLogin(creds, res, false);
        if (ctx == null) return res;
        try {
            Map<String, RouterModels.RouterDevice> byMac = new LinkedHashMap<>();

            // Home page clients (WE H188A)
            openView(ctx, "homePage", false);
            int okEndpoints = 0;
            int timeoutEndpoints = 0;
            String[][] sources = {
                {"", "wlan_homepage_lua.lua&InstNum=50"},
                {"localNetStatus", "accessdev_ssiddev_lua.lua"},
                {"", "accessdev_landevs_lua.lua"},
                {"", "accessdev_landev_lua.lua"},
                {"", "wlan_client_stat_lua.lua"},
                {"", "status_lan_info_lua.lua"},
                {"", "localnet_lan_info_lua"},
                {"", "home_wlan_assoc_lua.lua"},
                {"", "wlan_assoc_lua.lua"}
            };
            for (String[] src : sources) {
                try {
                    if (!src[0].isEmpty()) openView(ctx, src[0], true);
                    String tag = src[1];
                    LanHttpClient.Response r = fetchMenuData(ctx, tag, !tag.contains("InstNum="));
                    if (isSessionTimeout(r.body)) {
                        timeoutEndpoints++;
                        continue;
                    }
                    if (!isValidLuaXml(r)) continue;
                    okEndpoints++;
                    for (Map<String, String> row : parseInstances(r.body)) {
                        String mac = normalizeMac(getIgnoreCase(row, "MACAddress", "MacAddr", "MACAddr", "mac"));
                        if (mac.isEmpty() || "00:00:00:00:00:00".equals(mac) || !mac.contains(":")) continue;
                        String active = getIgnoreCase(row, "Active");
                        if ("0".equals(active) || "false".equalsIgnoreCase(active)) continue;
                        String iface = (
                            getIgnoreCase(row, "InterfaceType", "AliasName", "NetworkType", "Band", "SSID") + " " + tag
                        ).toLowerCase(Locale.US);
                        String band = "2.4 GHz";
                        if (iface.contains("5g") || iface.contains("wlan5") || iface.contains("ap5") || iface.contains("ac")) {
                            band = "5 GHz";
                        } else if (iface.contains("landev") || iface.contains("status_lan") || iface.contains("localnet_lan") || iface.contains("eth") || iface.contains("lan")) {
                            band = "LAN";
                        }

                        RouterModels.RouterDevice d = byMac.getOrDefault(mac, new RouterModels.RouterDevice());
                        d.mac = mac;
                        String ip = getIgnoreCase(row, "IPAddress", "IpAddr", "IPv4Address", "IP");
                        if (!ip.isEmpty()) d.ip = ip;
                        String hn = getIgnoreCase(row, "HostName", "DeviceName", "Name");
                        if (!hn.isEmpty() && !"--".equals(hn)) d.name = hn;
                        if (d.name.isEmpty()) d.name = "Device (" + mac.substring(Math.max(0, mac.length() - 5)) + ")";
                        d.band = band;
                        d.active = true;
                        byMac.put(mac, d);
                    }
                } catch (Exception ignored) {}
            }

            if (okEndpoints == 0 && timeoutEndpoints > 0) {
                return RouterModels.RouterResult.fail("Router returned SessionTimeout on all device endpoints. Tap Run Router Diagnostics.");
            }

            List<BlockedEntry> blocked = fetchAllBlocked(ctx);
            for (BlockedEntry be : blocked) {
                RouterModels.RouterDevice existing = byMac.get(be.device.mac);
                if (existing != null) {
                    existing.blocked = true;
                    existing.ruleId = be.device.ruleId;
                } else {
                    byMac.put(be.device.mac, be.device);
                }
            }

            res.ok = true;
            res.modelHint = ctx.model;
            res.devices = new ArrayList<>(byMac.values());
            res.message = "Connected to " + ctx.model + " (" + res.devices.size() + " devices)";
            if (res.devices.isEmpty()) {
                res.message += " — tap Run Router Diagnostics if devices are missing.";
            }
            return res;
        } finally {
            safeLogout(ctx);
        }
    }

    private static void addMacOctets(Map<String, String> fields, String prefix, String mac) {
        String[] parts = mac.split(":");
        if (parts.length == 6) {
            for (int i = 0; i < 6; i++) fields.put(prefix + i, parts[i].toUpperCase(Locale.US));
        }
    }

    private static class PostOutcome {
        boolean ok;
        String err = "";
    }

    private PostOutcome postSignedOrPlain(SessionCtx ctx, String tag, String viewTag, boolean withMenu3, Map<String, String> fields, boolean tryWithoutCheck) {
        PostOutcome out = new PostOutcome();
        for (int mode = 0; mode < (tryWithoutCheck ? 2 : 1); mode++) {
            try {
                if (viewTag != null && !viewTag.isEmpty()) openView(ctx, viewTag, withMenu3);
                String tok = ctx.writeToken();
                String body = buildFormBody(fields, tok, false);
                Map<String, String> h = ajaxHeaders(ctx.baseUrl);
                if (mode == 0) {
                    String chk = buildCheckHeader(body, ctx.customPem);
                    if (!chk.isEmpty()) h.put("Check", chk);
                }
                LanHttpClient.Response r = ctx.http.postForm(
                    ctx.baseUrl + "/?_type=menuData&_tag=" + tag,
                    body, h, 8000
                );
                if (isSessionTimeout(r.body)) {
                    out.err = "SessionTimeout";
                    return out;
                }
                String err = xmlError(r.body);
                if (r.code == 200 && err.isEmpty()) {
                    out.ok = true;
                    return out;
                }
                out.err = err.isEmpty() ? ("HTTP " + r.code) : err;
            } catch (Exception e) {
                out.err = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            }
        }
        return out;
    }

    @Override
    public RouterModels.RouterResult setBlocked(RouterModels.RouterCredentials creds, String mac, String ip, String name, boolean blocked) {
        String normMac = normalizeMac(mac);
        if (!normMac.matches("^([0-9A-F]{2}:){5}[0-9A-F]{2}$")) {
            return RouterModels.RouterResult.fail("Valid MAC address required (AA:BB:CC:DD:EE:FF).");
        }
        RouterModels.RouterResult failOut = new RouterModels.RouterResult();
        failOut.driverId = getId();
        SessionCtx ctx = openAndLogin(creds, failOut, false);
        if (ctx == null) return failOut;

        try {
            String safeName = (name == null ? "NG" : name).replaceAll("[^a-zA-Z0-9_-]", "");
            if (safeName.isEmpty()) safeName = "NG_" + normMac.replace(":", "").substring(6);
            if (safeName.length() > 16) safeName = safeName.substring(0, 16);

            if (!blocked) {
                List<BlockedEntry> existing = fetchAllBlocked(ctx);
                int deleted = 0;
                String lastErr = "Device was not found in router block lists.";
                for (BlockedEntry be : existing) {
                    if (!normMac.equalsIgnoreCase(be.device.mac)) continue;
                    String instId = be.device.ruleId;
                    if (instId.isEmpty()) continue;

                    Map<String, String> f = new LinkedHashMap<>();
                    f.put("IF_ACTION", "Delete");
                    f.put("_InstID", instId);
                    String viewTag = "wlanMacFilter";
                    if ("firewall_macfilterv3_lua.lua".equals(be.endpoint)) {
                        viewTag = "filterCriteria";
                        for (String k : new String[]{"Name", "Type", "SrcMacAddr", "DstMacAddr", "Protocol"}) {
                            String v = getIgnoreCase(be.rawRow, k);
                            if (!v.isEmpty()) f.put(k, v);
                        }
                        addMacOctets(f, "sub_SrcMacAddr", normMac);
                    } else if ("wlan_macfilterrule_lua.lua".equals(be.endpoint)) {
                        viewTag = "wlanAdvanced";
                        for (String k : new String[]{"Name", "Interface", "MACAddress"}) {
                            String v = getIgnoreCase(be.rawRow, k);
                            if (!v.isEmpty()) f.put(k, v);
                        }
                        addMacOctets(f, "sub_MACAddress", normMac);
                    } else {
                        if ("localnet_macfilter_lua.lua".equals(be.endpoint)) viewTag = "localNetStatus";
                        f.put("MACAddress", normMac);
                        addMacOctets(f, "sub_MACAddress", normMac);
                    }
                    refreshWriteToken(ctx);
                    PostOutcome po = postSignedOrPlain(ctx, be.endpoint, viewTag, true, f, true);
                    if (po.ok) deleted++;
                    else lastErr = be.endpoint + ": " + po.err;
                }
                if (deleted > 0) return RouterModels.RouterResult.ok("Device unblocked on router (" + deleted + " rule removed).");
                return RouterModels.RouterResult.fail("Unblock failed: " + lastErr);
            }

            List<String> errors = new ArrayList<>();

            // Engine 1: Firewall MAC filter v3 (blocks both Wi-Fi & LAN internet traffic)
            openView(ctx, "filterCriteria", true);
            try {
                LanHttpClient.Response rg = fetchMenuData(ctx, "firewall_filterglobal_lua.lua", true);
                LanHttpClient.Response rf = fetchMenuData(ctx, "firewall_macfilterv3_lua.lua", true);
                if (isValidLuaXml(rg) && isValidLuaXml(rf)) {
                    List<Map<String, String>> gRows = parseInstances(rg.body);
                    Map<String, String> gCfg = gRows.isEmpty() ? new HashMap<>() : gRows.get(0);
                    if ("Permit".equalsIgnoreCase(getIgnoreCase(gCfg, "MacFilterTarget"))) {
                        return RouterModels.RouterResult.fail("Router MAC filter is in White List (Permit) mode. Blocking automatically is disabled for safety.");
                    }
                    if (!"1".equals(getIgnoreCase(gCfg, "MacFilterEnable"))) {
                        Map<String, String> gf = new LinkedHashMap<>();
                        gf.put("IF_ACTION", "Apply");
                        String gid = getIgnoreCase(gCfg, "_InstID");
                        if (!gid.isEmpty()) gf.put("_InstID", gid);
                        gf.put("MacFilterEnable", "1");
                        gf.put("MacFilterTarget", "Discard");
                        for (String uk : new String[]{"UrlFilterEnable", "UrlFilterTarget"}) {
                            String uv = getIgnoreCase(gCfg, uk);
                            if (!uv.isEmpty()) gf.put(uk, uv);
                        }
                        refreshWriteToken(ctx);
                        postSignedOrPlain(ctx, "firewall_filterglobal_lua.lua", "filterCriteria", true, gf, true);
                    }
                    Map<String, String> ff = new LinkedHashMap<>();
                    ff.put("IF_ACTION", "Apply");
                    ff.put("_InstID", "-1");
                    ff.put("Name", "NG_" + normMac.replace(":", "").substring(6));
                    ff.put("Type", "Route");
                    ff.put("SrcMacAddr", normMac);
                    ff.put("DstMacAddr", "00:00:00:00:00:00");
                    ff.put("Protocol", "ALL");
                    addMacOctets(ff, "sub_SrcMacAddr", normMac);
                    addMacOctets(ff, "sub_DstMacAddr", "00:00:00:00:00:00");
                    refreshWriteToken(ctx);
                    PostOutcome po = postSignedOrPlain(ctx, "firewall_macfilterv3_lua.lua", "filterCriteria", true, ff, true);
                    if (po.ok) return RouterModels.RouterResult.ok("Device blocked via Firewall MAC Filter.");
                    errors.add("fw_v3=" + po.err);
                } else {
                    errors.add("fw_v3=" + xmlError(rg.body + rf.body));
                }
            } catch (Exception e) { errors.add("fw_v3=" + e.getClass().getSimpleName()); }

            // Engine 2: WLAN ACL rule (blocks Wi-Fi association)
            openView(ctx, "wlanAdvanced", true);
            try {
                LanHttpClient.Response rp = fetchMenuData(ctx, "wlan_macfilteraclpolicy_lua.lua", true);
                LanHttpClient.Response rr = fetchMenuData(ctx, "wlan_macfilterrule_lua.lua", true);
                if (isValidLuaXml(rp) && isValidLuaXml(rr)) {
                    List<Map<String, String>> policies = parseInstances(rp.body);
                    Map<String, String> picked = null;
                    int pickedIdx = 0;
                    for (int i = 0; i < policies.size(); i++) {
                        if (!getIgnoreCase(policies.get(i), "ACLPolicy").isEmpty()) {
                            picked = policies.get(i);
                            pickedIdx = i;
                            break;
                        }
                    }
                    if (picked != null) {
                        String pol = getIgnoreCase(picked, "ACLPolicy");
                        if ("Allow".equalsIgnoreCase(pol)) {
                            return RouterModels.RouterResult.fail("Router WLAN ACL is in White List (Allow) mode. Switching automatically is disabled for safety.");
                        }
                        if (!"Ban".equalsIgnoreCase(pol)) {
                            Map<String, String> pf = new LinkedHashMap<>();
                            pf.put("IF_ACTION", "Apply");
                            pf.put("_InstID_" + pickedIdx, getIgnoreCase(picked, "_InstID"));
                            pf.put("ACLPolicy_" + pickedIdx, "Ban");
                            pf.put("Btn_cancel_MACFilterACLPolicy_" + pickedIdx, "");
                            pf.put("Btn_apply_MACFilterACLPolicy_" + pickedIdx, "");
                            refreshWriteToken(ctx);
                            postSignedOrPlain(ctx, "wlan_macfilteraclpolicy_lua.lua", "wlanAdvanced", true, pf, true);
                        }
                        String iface = getIgnoreCase(picked, "_InstID");
                        if (iface.isEmpty()) iface = "DEV.WIFI.AP1";
                        Map<String, String> rf = new LinkedHashMap<>();
                        rf.put("IF_ACTION", "Apply");
                        rf.put("_InstID", "-1");
                        rf.put("Name", safeName);
                        rf.put("Interface", iface);
                        rf.put("MACAddress", normMac);
                        addMacOctets(rf, "sub_MACAddress", normMac);
                        refreshWriteToken(ctx);
                        PostOutcome po = postSignedOrPlain(ctx, "wlan_macfilterrule_lua.lua", "wlanAdvanced", true, rf, true);
                        if (po.ok) return RouterModels.RouterResult.ok("Device blocked via Wi-Fi ACL Filter.");
                        errors.add("wlan_acl=" + po.err);
                    }
                } else {
                    errors.add("wlan_acl=" + xmlError(rp.body + rr.body));
                }
            } catch (Exception e) { errors.add("wlan_acl=" + e.getClass().getSimpleName()); }

            // Engine 3: localnet_macfilter_lua.lua & legacy MAC filter endpoints
            String[][] legacy = {
                {"localNetStatus", "localnet_macfilter_lua.lua"},
                {"wlanMacFilter", "wlan_macfilter_lua.lua"},
                {"macFilter", "firewall_macfilter_lua.lua"},
                {"wlanSecurity", "accessdev_macfilter_lua.lua"}
            };
            for (String[] pair : legacy) {
                Map<String, String> lf = new LinkedHashMap<>();
                lf.put("IF_ACTION", "Apply");
                lf.put("_InstID", "-1");
                lf.put("Enable", "1");
                lf.put("Policy", "Discard");
                lf.put("FilterMode", "Discard");
                lf.put("MACAddress", normMac);
                lf.put("Name", safeName);
                addMacOctets(lf, "sub_MACAddress", normMac);
                refreshWriteToken(ctx);
                PostOutcome po = postSignedOrPlain(ctx, pair[1], pair[0], true, lf, true);
                if (po.ok) return RouterModels.RouterResult.ok("Device blocked via router MAC Filter.");
                errors.add(pair[1].replace("_lua.lua", "") + "=" + po.err);
            }

            return RouterModels.RouterResult.fail("ZTE MAC filter rejected [" + String.join(", ", errors) + "]. Run Router Diagnostics.");
        } finally {
            safeLogout(ctx);
        }
    }

    @Override
    public RouterModels.RouterResult setSpeedLimit(RouterModels.RouterCredentials creds, String mac, String ip, double downMbps, double upMbps) {
        return RouterModels.RouterResult.fail("Stock ZTE H188A (WE) firmware does not expose a per-device bandwidth limit API.");
    }

    @Override
    public RouterModels.RouterResult reboot(RouterModels.RouterCredentials creds) {
        RouterModels.RouterResult res = new RouterModels.RouterResult();
        res.driverId = getId();
        SessionCtx ctx = openAndLogin(creds, res, false);
        if (ctx == null) return res;
        try {
            Map<String, String> f = new LinkedHashMap<>();
            f.put("IF_ACTION", "Restart");
            f.put("Btn_restart", "");
            refreshWriteToken(ctx);
            PostOutcome po = postSignedOrPlain(ctx, "devmgr_restartmgr_lua.lua", "rebootAndReset", true, f, true);
            if (!po.ok) {
                Map<String, String> f2 = new LinkedHashMap<>();
                f2.put("IF_ACTION", "devrestart");
                po = postSignedOrPlain(ctx, "devmgr_restartmgr_lua.lua", "rebootAndReset", false, f2, true);
            }
            if (po.ok) return RouterModels.RouterResult.ok("Reboot command sent to ZTE router.");
            return RouterModels.RouterResult.fail("Reboot rejected: " + po.err);
        } finally {
            safeLogout(ctx);
        }
    }

    /** Redacted diagnostics: runs full probe EVEN if verifyLuaSession failed! NEVER prints secrets. */
    @Override
    public RouterModels.RouterResult diagnose(RouterModels.RouterCredentials creds) {
        RouterModels.RouterResult res = new RouterModels.RouterResult();
        res.driverId = getId();
        StringBuilder sb = new StringBuilder();
        sb.append("=== ZTE Diagnostics v2.0.1 (Redacted) ===\n");
        SessionCtx ctx = openAndLogin(creds, res, true);
        if (ctx == null) {
            sb.append("LOGIN FAILED: ").append(res.message).append("\n");
            res.ok = false;
            res.modelHint = sb.toString();
            return res;
        }
        try {
            sb.append("Base: ").append(ctx.baseUrl).append(" | Model: ").append(ctx.model).append("\n");
            sb.append("Verified: ").append(ctx.verified)
              .append(" | refresh=").append(ctx.loginNeedRefresh)
              .append(" | errType=").append(ctx.loginErrType.isEmpty() ? "-" : ctx.loginErrType)
              .append(" | postTok=").append(ctx.postHadSessToken).append("\n");
            sb.append("j3Keys: ").append(ctx.j3Keys).append("\n");
            sb.append("Cookies: ").append(ctx.http.getCookieNames()).append("\n");
            sb.append("Home: len=").append(ctx.homeHtml == null ? 0 : ctx.homeHtml.length())
              .append(" form=").append(ctx.homeHasLoginForm)
              .append(" preempt=").append(ctx.homeHasPreempt)
              .append(" tmpTokLen=").append(ctx.tmpToken.length())
              .append(" rsa=").append(!ctx.customPem.isEmpty()).append("\n");

            Set<String> tags = new LinkedHashSet<>();
            Matcher m = TAG_HINT_RE.matcher(ctx.homeHtml == null ? "" : ctx.homeHtml);
            while (m.find() && tags.size() < 25) tags.add(m.group(1));
            if (!tags.isEmpty()) sb.append("HomeTags: ").append(String.join(", ", tags)).append("\n");

            String[][] checks = {
                {"homePage|0", "wlan_homepage_lua.lua&InstNum=50"},
                {"", "devmgr_statusmgr_lua.lua"},
                {"", "accessdev_landev_lua.lua"},
                {"localNetStatus|1", "accessdev_ssiddev_lua.lua"},
                {"localNetStatus|1", "accessdev_landevs_lua.lua"},
                {"localNetStatus|1", "wlan_client_stat_lua.lua"},
                {"localNetStatus|1", "localnet_macfilter_lua.lua"},
                {"filterCriteria|1", "firewall_filterglobal_lua.lua"},
                {"filterCriteria|1", "firewall_macfilterv3_lua.lua"},
                {"wlanAdvanced|1", "wlan_macfilteraclpolicy_lua.lua"},
                {"wlanAdvanced|1", "wlan_macfilterrule_lua.lua"},
                {"wlanMacFilter|1", "wlan_macfilter_lua.lua"}
            };
            String lastView = "";
            for (String[] chk : checks) {
                if (!chk[0].isEmpty() && !chk[0].equals(lastView)) {
                    String[] vp = chk[0].split("\\|");
                    LanHttpClient.Response vr = openView(ctx, vp[0], "1".equals(vp[1]));
                    if (vr != null) {
                        sb.append("[view:").append(vp[0]).append("] HTTP ").append(vr.code)
                          .append(" len=").append(vr.body == null ? 0 : vr.body.length())
                          .append(" err=").append(xmlError(vr.body).isEmpty() ? "OK" : xmlError(vr.body))
                          .append("\n");
                    }
                    lastView = chk[0];
                }
                try {
                    LanHttpClient.Response r = fetchMenuData(ctx, chk[1], !chk[1].contains("InstNum="));
                    String b = r.body == null ? "" : r.body;
                    String err = xmlError(b);
                    List<Map<String, String>> inst = parseInstances(b);
                    String keys = inst.isEmpty() ? "" : String.join(",", inst.get(0).keySet());
                    if (keys.length() > 70) keys = keys.substring(0, 70) + "...";
                    sb.append("[").append(chk[1]).append("] HTTP ").append(r.code)
                      .append(" len=").append(b.length())
                      .append(" err=").append(err.isEmpty() ? "OK" : err)
                      .append(" count=").append(inst.size());
                    if (!keys.isEmpty()) sb.append(" {").append(keys).append("}");
                    sb.append("\n");
                } catch (Exception e) {
                    sb.append("[").append(chk[1]).append("] EXC ").append(e.getClass().getSimpleName()).append("\n");
                }
            }
            res.ok = ctx.verified;
            res.message = ctx.verified ? "Diagnostics completed (verified)." : "Diagnostics completed (session NOT verified — copy report!).";
            res.modelHint = sb.toString();
            return res;
        } finally {
            safeLogout(ctx);
        }
    }
}
