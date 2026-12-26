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
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;

/**
 * Direct authenticated driver for ZTE ZXHN H188A / H168N / H288A Lua web UI
 * (commonly used by WE / Vodafone Egypt on https://192.168.1.1).
 *
 * Uses the router's legitimate login credentials supplied by the router owner.
 * Supports: connected device list (IP, MAC, HostName, Band), blocked MAC list,
 * one-tap Block / Unblock (MAC Filter), and Reboot. Always logs out cleanly
 * because ZTE firmware permits only a single active admin session at a time.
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
    private static final Pattern PAIR_RE = Pattern.compile("<ParaName>\\s*([^<]*?)\\s*</ParaName>\\s*<ParaValue>\\s*([^<]*?)\\s*</ParaValue>", Pattern.DOTALL);
    private static final Pattern ERR_STR_RE = Pattern.compile("<IF_ERRORSTR>\\s*([^<]*)\\s*</IF_ERRORSTR>");
    private static final Pattern ERR_ID_RE = Pattern.compile("<IF_ERRORID>\\s*([^<]*)\\s*</IF_ERRORID>");
    private static final Pattern TOKEN_XML_RE = Pattern.compile("<ajax_response_xml_root>\\s*([^<]*)\\s*</ajax_response_xml_root>");
    private static final Pattern TMP_TOK_RE = Pattern.compile("_sessionTmpToken\\s*=\\s*[\"']([^\"']+)[\"']");
    private static final Pattern HEX_ESC_RE = Pattern.compile("\\\\x([0-9a-fA-F]{2})");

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

    private static String buildCheckHeader(String postData) {
        try {
            String digestHex = sha256Hex(postData);
            byte[] der = Base64.decode(ZTE_PUBKEY_B64, Base64.DEFAULT);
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
        Matcher m = HEX_ESC_RE.matcher(input);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(m.group(1), 16))));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String enc(String v) throws Exception {
        return URLEncoder.encode(v == null ? "" : v, "UTF-8");
    }

    private static String extract(Pattern p, String text) {
        if (text == null) return "";
        Matcher m = p.matcher(text);
        return m.find() ? m.group(1).trim() : "";
    }

    private static String xmlError(String xml) {
        String errStr = extract(ERR_STR_RE, xml);
        String errId = extract(ERR_ID_RE, xml);
        if (!errId.isEmpty() && !"0".equals(errId)) return errStr.isEmpty() ? ("Error " + errId) : errStr;
        if (!errStr.isEmpty() && !"SUCC".equalsIgnoreCase(errStr) && !"SUCCESS".equalsIgnoreCase(errStr) && !"OK".equalsIgnoreCase(errStr)) {
            return errStr;
        }
        return "";
    }

    private static Map<String, String> baseHeaders(String baseUrl) {
        Map<String, String> h = new HashMap<>();
        h.put("Referer", baseUrl + "/");
        h.put("Origin", baseUrl);
        return h;
    }

    private static class SessionCtx {
        LanHttpClient http;
        String baseUrl;
        String sessionToken = "";
        boolean loggedIn = false;
    }

    private SessionCtx openAndLogin(RouterModels.RouterCredentials creds, RouterModels.RouterResult failOut) {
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
        for (String base : candidates) {
            try {
                LanHttpClient http = new LanHttpClient(creds.trustLocalCert);
                http.putCookie("_TESTCOOKIESUPPORT", "1");
                Map<String, String> hdr = baseHeaders(base);

                // Step 1: sess_token
                LanHttpClient.Response r1 = http.get(base + "/?_type=loginData&_tag=login_entry", hdr, 5000);
                if (r1.code != 200 || !r1.body.trim().startsWith("{")) {
                    lastErr = "HTTP " + r1.code + " on " + base;
                    continue;
                }
                JSONObject j1 = new JSONObject(r1.body);
                int lockTime = j1.optInt("lockingTime", 0);
                if (lockTime > 0) {
                    failOut.ok = false;
                    failOut.message = "Router is locked for " + lockTime + "s after wrong login attempts.";
                    return null;
                }
                String sessTok = j1.optString("sess_token", "");
                if (sessTok.isEmpty()) {
                    lastErr = "Missing sess_token on " + base;
                    continue;
                }

                // Step 2: login_token
                LanHttpClient.Response r2 = http.get(base + "/?_type=loginData&_tag=login_token&_=" + System.currentTimeMillis(), hdr, 5000);
                String loginTok = extract(TOKEN_XML_RE, r2.body);
                if (loginTok.isEmpty()) {
                    lastErr = "Empty login_token from router.";
                    continue;
                }

                // Step 3: login_entry POST with SHA256(password + login_token)
                String pwHash = sha256Hex(creds.password + loginTok);
                String post = "action=login&Username=" + enc(creds.username)
                    + "&Password=" + enc(pwHash)
                    + "&_sessionTOKEN=" + enc(sessTok);
                LanHttpClient.Response r3 = http.postForm(base + "/?_type=loginData&_tag=login_entry", post, hdr, 6000);
                JSONObject j3 = new JSONObject(r3.body);
                int lock3 = j3.optInt("lockingTime", 0);
                String errMsg = j3.optString("loginErrMsg", "");
                if (lock3 != 0) {
                    failOut.ok = false;
                    failOut.message = "Router login locked (" + lock3 + "s): " + errMsg;
                    return null;
                }
                if (!errMsg.isEmpty() && errMsg.toLowerCase(Locale.US).contains("password")) {
                    failOut.ok = false;
                    failOut.message = "Wrong router username or password: " + errMsg;
                    return null;
                }
                if (!errMsg.isEmpty() && errMsg.toLowerCase(Locale.US).contains("another user")) {
                    failOut.ok = false;
                    failOut.message = "Another admin browser session is open on the router. Close it and retry.";
                    return null;
                }
                if (j3.optInt("login_need_refresh", 0) == 1) {
                    try { http.get(base + "/", hdr, 4000); } catch (Exception ignored) {}
                }

                SessionCtx ctx = new SessionCtx();
                ctx.http = http;
                ctx.baseUrl = base;
                ctx.sessionToken = sessTok;
                ctx.loggedIn = true;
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
                baseHeaders(ctx.baseUrl),
                3000
            );
        } catch (Exception ignored) {}
    }

    private String preloadViewAndGetToken(SessionCtx ctx, String... viewTags) {
        Map<String, String> hdr = baseHeaders(ctx.baseUrl);
        for (String tag : viewTags) {
            try {
                LanHttpClient.Response r = ctx.http.get(
                    ctx.baseUrl + "/?_type=menuView&_tag=" + enc(tag) + "&Menu3Location=0&_=" + System.currentTimeMillis(),
                    hdr, 5000
                );
                String tok = extract(TMP_TOK_RE, r.body);
                if (!tok.isEmpty()) return unescapeHex(tok);
            } catch (Exception ignored) {}
        }
        try {
            LanHttpClient.Response r = ctx.http.get(ctx.baseUrl + "/?_type=loginData&_tag=login_entry", hdr, 4000);
            JSONObject j = new JSONObject(r.body);
            String st = j.optString("sess_token", "");
            if (!st.isEmpty()) return st;
        } catch (Exception ignored) {}
        return ctx.sessionToken;
    }

    private List<Map<String, String>> parseInstances(String xml) {
        List<Map<String, String>> out = new ArrayList<>();
        if (xml == null || xml.isEmpty()) return out;
        Matcher im = INSTANCE_RE.matcher(xml);
        while (im.find()) {
            String block = im.group(1);
            Map<String, String> row = new HashMap<>();
            Matcher pm = PAIR_RE.matcher(block);
            while (pm.find()) {
                row.put(pm.group(1).trim(), pm.group(2).trim());
            }
            if (!row.isEmpty()) out.add(row);
        }
        return out;
    }

    private List<RouterModels.RouterDevice> fetchBlockedList(SessionCtx ctx) {
        List<RouterModels.RouterDevice> blocked = new ArrayList<>();
        preloadViewAndGetToken(ctx, "wlanMacFilter", "macFilter", "wlanSecurity");
        String[] tags = {"wlan_macfilter_lua.lua", "firewall_macfilter_lua.lua", "accessdev_macfilter_lua.lua"};
        for (String tag : tags) {
            try {
                LanHttpClient.Response r = ctx.http.get(
                    ctx.baseUrl + "/?_type=menuData&_tag=" + tag + "&_=" + System.currentTimeMillis(),
                    baseHeaders(ctx.baseUrl), 5000
                );
                if (!xmlError(r.body).isEmpty()) continue;
                List<Map<String, String>> rows = parseInstances(r.body);
                for (Map<String, String> row : rows) {
                    String mac = row.getOrDefault("MACAddress", row.getOrDefault("MacAddr", "")).toUpperCase(Locale.US);
                    if (mac.isEmpty() || "00:00:00:00:00:00".equals(mac)) continue;
                    RouterModels.RouterDevice d = new RouterModels.RouterDevice();
                    d.mac = mac;
                    d.ip = "";
                    d.name = row.getOrDefault("Name", row.getOrDefault("Alias", "Blocked Device"));
                    d.band = "MAC Filter";
                    d.blocked = true;
                    d.active = false;
                    d.ruleId = row.getOrDefault("_InstID", "");
                    blocked.add(d);
                }
                if (!blocked.isEmpty()) break;
            } catch (Exception ignored) {}
        }
        return blocked;
    }

    @Override
    public RouterModels.RouterResult testAndSync(RouterModels.RouterCredentials creds) {
        RouterModels.RouterResult res = new RouterModels.RouterResult();
        res.driverId = getId();
        SessionCtx ctx = openAndLogin(creds, res);
        if (ctx == null) return res;
        try {
            Map<String, RouterModels.RouterDevice> byMac = new LinkedHashMap<>();
            preloadViewAndGetToken(ctx, "homePage", "localNetStatus", "lanDev");

            String[] devTags = {
                "accessdev_ssiddev_lua.lua",
                "accessdev_landevs_lua.lua",
                "accessdev_landev_lua.lua",
                "wlan_client_stat_lua.lua"
            };
            for (String tag : devTags) {
                try {
                    LanHttpClient.Response r = ctx.http.get(
                        ctx.baseUrl + "/?_type=menuData&_tag=" + tag + "&_=" + System.currentTimeMillis(),
                        baseHeaders(ctx.baseUrl), 6000
                    );
                    if (!xmlError(r.body).isEmpty()) continue;
                    for (Map<String, String> row : parseInstances(r.body)) {
                        String mac = row.getOrDefault("MACAddress", row.getOrDefault("MacAddr", "")).toUpperCase(Locale.US);
                        if (mac.isEmpty() || "00:00:00:00:00:00".equals(mac)) continue;
                        String active = row.getOrDefault("Active", "1");
                        if ("0".equals(active) || "false".equalsIgnoreCase(active)) continue;
                        String iface = (row.getOrDefault("InterfaceType", "") + " " + row.getOrDefault("AliasName", "") + " " + tag).toLowerCase(Locale.US);
                        String band = "2.4 GHz";
                        if (iface.contains("5g") || iface.contains("wlan5") || iface.contains("ac")) band = "5 GHz";
                        else if (iface.contains("landev") || iface.contains("eth") || iface.contains("lan")) band = "LAN";

                        RouterModels.RouterDevice d = byMac.getOrDefault(mac, new RouterModels.RouterDevice());
                        d.mac = mac;
                        String ip = row.getOrDefault("IPAddress", row.getOrDefault("IpAddr", ""));
                        if (!ip.isEmpty()) d.ip = ip;
                        String hn = row.getOrDefault("HostName", row.getOrDefault("DeviceName", ""));
                        if (!hn.isEmpty()) d.name = hn;
                        if (d.name.isEmpty()) d.name = "Device (" + mac.substring(Math.max(0, mac.length() - 5)) + ")";
                        d.band = band;
                        d.active = true;
                        byMac.put(mac, d);
                    }
                } catch (Exception ignored) {}
            }

            List<RouterModels.RouterDevice> blocked = fetchBlockedList(ctx);
            for (RouterModels.RouterDevice b : blocked) {
                RouterModels.RouterDevice existing = byMac.get(b.mac);
                if (existing != null) {
                    existing.blocked = true;
                    existing.ruleId = b.ruleId;
                } else {
                    byMac.put(b.mac, b);
                }
            }

            res.ok = true;
            res.devices = new ArrayList<>(byMac.values());
            res.message = "Connected to " + ctx.baseUrl + " (" + res.devices.size() + " devices)";
            return res;
        } finally {
            safeLogout(ctx);
        }
    }

    @Override
    public RouterModels.RouterResult setBlocked(RouterModels.RouterCredentials creds, String mac, String ip, String name, boolean blocked) {
        RouterModels.RouterResult res = new RouterModels.RouterResult();
        res.driverId = getId();
        String normMac = (mac == null ? "" : mac.trim().toUpperCase(Locale.US));
        if (!normMac.matches("^([0-9A-F]{2}:){5}[0-9A-F]{2}$")) {
            return RouterModels.RouterResult.fail("Valid MAC address required (AA:BB:CC:DD:EE:FF).");
        }
        SessionCtx ctx = openAndLogin(creds, res);
        if (ctx == null) return res;
        try {
            String safeName = (name == null ? "Blocked" : name).replaceAll("[^a-zA-Z0-9_-]", "");
            if (safeName.isEmpty()) safeName = "NG_" + normMac.replace(":", "").substring(6);

            String tok = preloadViewAndGetToken(ctx, "wlanMacFilter", "macFilter", "wlanSecurity");
            String[] tags = {"wlan_macfilter_lua.lua", "firewall_macfilter_lua.lua", "accessdev_macfilter_lua.lua"};

            if (!blocked) {
                // Find exact _InstID for reliable deletion
                List<RouterModels.RouterDevice> existing = fetchBlockedList(ctx);
                String instId = "";
                for (RouterModels.RouterDevice b : existing) {
                    if (normMac.equalsIgnoreCase(b.mac)) {
                        instId = b.ruleId;
                        break;
                    }
                }
                for (String tag : tags) {
                    try {
                        String post = "IF_ACTION=Delete"
                            + (instId.isEmpty() ? "" : "&_InstID=" + enc(instId))
                            + "&MACAddress=" + enc(normMac)
                            + "&_sessionTOKEN=" + enc(tok);
                        Map<String, String> h = baseHeaders(ctx.baseUrl);
                        String chk = buildCheckHeader(post);
                        if (!chk.isEmpty()) h.put("Check", chk);
                        LanHttpClient.Response r = ctx.http.postForm(ctx.baseUrl + "/?_type=menuData&_tag=" + tag + "&_=" + System.currentTimeMillis(), post, h, 6000);
                        String err = xmlError(r.body);
                        if (r.code == 200 && err.isEmpty()) {
                            return RouterModels.RouterResult.ok("Device unblocked on router.");
                        }
                    } catch (Exception ignored) {}
                }
                return RouterModels.RouterResult.fail("Router did not accept the unblock rule on this firmware.");
            } else {
                String lastErr = "No matching MAC filter endpoint accepted the rule.";
                for (String tag : tags) {
                    try {
                        String post = "IF_ACTION=Apply&_InstID=-1&Enable=1&Policy=Discard&FilterMode=Discard"
                            + "&MACAddress=" + enc(normMac)
                            + "&Name=" + enc(safeName)
                            + "&_sessionTOKEN=" + enc(tok);
                        Map<String, String> h = baseHeaders(ctx.baseUrl);
                        String chk = buildCheckHeader(post);
                        if (!chk.isEmpty()) h.put("Check", chk);
                        LanHttpClient.Response r = ctx.http.postForm(ctx.baseUrl + "/?_type=menuData&_tag=" + tag + "&_=" + System.currentTimeMillis(), post, h, 6000);
                        String err = xmlError(r.body);
                        if (r.code == 200 && err.isEmpty()) {
                            return RouterModels.RouterResult.ok("Device blocked via router MAC Filter.");
                        }
                        if (!err.isEmpty()) lastErr = err;
                    } catch (Exception e) {
                        lastErr = e.getMessage() != null ? e.getMessage() : lastErr;
                    }
                }
                return RouterModels.RouterResult.fail("ZTE MAC filter error: " + lastErr);
            }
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
        SessionCtx ctx = openAndLogin(creds, res);
        if (ctx == null) return res;
        try {
            String tok = preloadViewAndGetToken(ctx, "rebootAndReset");
            String post = "IF_ACTION=Restart&Btn_restart=&_sessionTOKEN=" + enc(tok);
            Map<String, String> h = baseHeaders(ctx.baseUrl);
            String chk = buildCheckHeader(post);
            if (!chk.isEmpty()) h.put("Check", chk);
            LanHttpClient.Response r = ctx.http.postForm(
                ctx.baseUrl + "/?_type=menuData&_tag=devmgr_restartmgr_lua.lua&_=" + System.currentTimeMillis(),
                post, h, 10000
            );
            String err = xmlError(r.body);
            if (r.code == 200 && err.isEmpty()) {
                return RouterModels.RouterResult.ok("Reboot command sent to ZTE router.");
            }
            return RouterModels.RouterResult.fail("Reboot rejected: " + (err.isEmpty() ? ("HTTP " + r.code) : err));
        } catch (Exception e) {
            return RouterModels.RouterResult.fail("Reboot failed: " + e.getMessage());
        } finally {
            safeLogout(ctx);
        }
    }
}
