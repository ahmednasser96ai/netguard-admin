package com.netguard.admin;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Lightweight cookie-aware HTTP client for talking to local home routers.
 * Self-signed HTTPS trust is strictly scoped to private LAN IP addresses only
 * (192.168.x.x, 10.x.x.x, 172.16-31.x.x, 127.x.x.x) and only when enabled by the user.
 */
public class LanHttpClient {
    public static class Response {
        public int code;
        public String body = "";
        public String finalUrl = "";
        public Map<String, List<String>> headers = new HashMap<>();
    }

    private final Map<String, String> cookies = new HashMap<>();
    private final boolean trustLocalCert;
    private SSLContext localSslContext;

    public LanHttpClient(boolean trustLocalCert) {
        this.trustLocalCert = trustLocalCert;
        if (trustLocalCert) {
            try {
                TrustManager[] tms = new TrustManager[]{new X509TrustManager() {
                    @Override public void checkClientTrusted(X509Certificate[] chain, String authType) {}
                    @Override public void checkServerTrusted(X509Certificate[] chain, String authType) {}
                    @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                }};
                localSslContext = SSLContext.getInstance("TLS");
                localSslContext.init(null, tms, new SecureRandom());
            } catch (Exception ignored) {}
        }
    }

    public static boolean isPrivateLanHost(String host) {
        if (host == null) return false;
        String h = host.trim();
        if (h.startsWith("192.168.") || h.startsWith("10.") || h.startsWith("127.")) return true;
        if (h.startsWith("172.")) {
            String[] p = h.split("\\.");
            if (p.length >= 2) {
                try {
                    int second = Integer.parseInt(p[1]);
                    return second >= 16 && second <= 31;
                } catch (Exception ignored) {}
            }
        }
        return false;
    }

    public void putCookie(String name, String value) {
        if (name == null || name.isEmpty()) return;
        if (value == null || value.isEmpty()) cookies.remove(name);
        else cookies.put(name, value);
    }

    public List<String> getCookieNames() {
        List<String> names = new ArrayList<>(cookies.keySet());
        Collections.sort(names);
        return names;
    }

    public boolean hasCookie(String name) {
        String v = cookies.get(name);
        return v != null && !v.isEmpty();
    }

    private String cookieHeader() {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : cookies.entrySet()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(e.getKey()).append("=").append(e.getValue());
        }
        return sb.toString();
    }

    private void storeCookies(Map<String, List<String>> hdrs) {
        if (hdrs == null) return;
        for (Map.Entry<String, List<String>> e : hdrs.entrySet()) {
            if (e.getKey() == null || !e.getKey().equalsIgnoreCase("Set-Cookie")) continue;
            for (String sc : e.getValue()) {
                int semi = sc.indexOf(';');
                String pair = semi > 0 ? sc.substring(0, semi) : sc;
                int eq = pair.indexOf('=');
                if (eq > 0) {
                    String k = pair.substring(0, eq).trim();
                    String v = pair.substring(eq + 1).trim();
                    if (!k.isEmpty()) {
                        if (v.isEmpty() || "deleted".equalsIgnoreCase(v)) cookies.remove(k);
                        else cookies.put(k, v);
                    }
                }
            }
        }
    }

    private String getHeaderIgnoreCase(Map<String, List<String>> hdrs, String name) {
        if (hdrs == null) return "";
        for (Map.Entry<String, List<String>> e : hdrs.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(name)) {
                if (e.getValue() != null && !e.getValue().isEmpty()) {
                    return e.getValue().get(0);
                }
            }
        }
        return "";
    }

    public Response request(String method, String urlStr, String body, Map<String, String> extraHeaders, int timeoutMs) throws Exception {
        String curUrl = urlStr;
        String curMethod = method;
        String curBody = body;

        for (int hop = 0; hop < 4; hop++) {
            URL url = new URL(curUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            if (conn instanceof HttpsURLConnection && trustLocalCert && localSslContext != null && isPrivateLanHost(url.getHost())) {
                HttpsURLConnection hc = (HttpsURLConnection) conn;
                hc.setSSLSocketFactory(localSslContext.getSocketFactory());
                HostnameVerifier lanVerifier = (hostname, session) -> isPrivateLanHost(hostname);
                hc.setHostnameVerifier(lanVerifier);
            }

            conn.setRequestMethod(curMethod);
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/124.0 Safari/537.36");
            conn.setRequestProperty("Accept", "*/*");
            boolean skipAjax = extraHeaders != null && "".equals(extraHeaders.get("X-Requested-With"));
            if (!skipAjax) {
                conn.setRequestProperty("X-Requested-With", "XMLHttpRequest");
            }
            String ck = cookieHeader();
            if (!ck.isEmpty()) conn.setRequestProperty("Cookie", ck);
            if (extraHeaders != null) {
                for (Map.Entry<String, String> e : extraHeaders.entrySet()) {
                    if ("X-Requested-With".equalsIgnoreCase(e.getKey()) && (e.getValue() == null || e.getValue().isEmpty())) {
                        continue;
                    }
                    conn.setRequestProperty(e.getKey(), e.getValue());
                }
            }

            if (curBody != null && ("POST".equals(curMethod) || "PUT".equals(curMethod) || "PATCH".equals(curMethod))) {
                conn.setDoOutput(true);
                byte[] bytes = curBody.getBytes(StandardCharsets.UTF_8);
                conn.setFixedLengthStreamingMode(bytes.length);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(bytes);
                }
            }

            Response r = new Response();
            r.finalUrl = curUrl;
            try {
                r.code = conn.getResponseCode();
                r.headers = conn.getHeaderFields();
                storeCookies(r.headers);

                // Follow same-host private-LAN redirects while keeping cookies intact.
                if (r.code == 301 || r.code == 302 || r.code == 303 || r.code == 307 || r.code == 308) {
                    String loc = getHeaderIgnoreCase(r.headers, "Location");
                    if (loc != null && !loc.isEmpty()) {
                        URL next = new URL(url, loc);
                        String nextHost = next.getHost().toLowerCase(Locale.US);
                        String origHost = url.getHost().toLowerCase(Locale.US);
                        if (nextHost.equals(origHost) && isPrivateLanHost(nextHost)) {
                            curUrl = next.toString();
                            if (r.code == 301 || r.code == 302 || r.code == 303) {
                                curMethod = "GET";
                                curBody = null;
                            }
                            continue;
                        }
                    }
                }

                InputStream is = (r.code >= 400) ? conn.getErrorStream() : conn.getInputStream();
                if (is != null) {
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
                    is.close();
                    r.body = bos.toString("UTF-8");
                }
            } finally {
                conn.disconnect();
            }
            return r;
        }
        throw new IllegalStateException("Too many redirects on router URL.");
    }

    public Response get(String urlStr, Map<String, String> headers, int timeoutMs) throws Exception {
        return request("GET", urlStr, null, headers, timeoutMs);
    }

    public Response postForm(String urlStr, String formBody, Map<String, String> headers, int timeoutMs) throws Exception {
        Map<String, String> h = new HashMap<>();
        if (headers != null) h.putAll(headers);
        h.putIfAbsent("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        return request("POST", urlStr, formBody, h, timeoutMs);
    }

    public Response postJson(String urlStr, String jsonBody, Map<String, String> headers, int timeoutMs) throws Exception {
        Map<String, String> h = new HashMap<>();
        if (headers != null) h.putAll(headers);
        h.putIfAbsent("Content-Type", "application/json");
        return request("POST", urlStr, jsonBody, h, timeoutMs);
    }
}
