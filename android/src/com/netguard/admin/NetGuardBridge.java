package com.netguard.admin;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.DhcpInfo;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.util.Base64;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class NetGuardBridge {
    private static final String PREFS = "netguard_secure_store";
    private static final String KEY_PW = "admin_pw_pbkdf2";
    private static final String KEY_FAILS = "admin_fail_count";
    private static final String KEY_LOCK = "admin_lock_until";
    private static final String KEY_STATE = "netguard_app_state_v1";

    private final MainActivity activity;
    private final WebView webView;
    private final SharedPreferences prefs;
    private final SecureCredStore credStore;
    private final RouterDriverManager driverManager;
    private final ExecutorService executor = Executors.newCachedThreadPool();

    public NetGuardBridge(MainActivity activity, WebView webView) {
        this.activity = activity;
        this.webView = webView;
        this.prefs = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        this.credStore = new SecureCredStore(activity);
        this.driverManager = new RouterDriverManager();
    }

    public void shutdown() {
        executor.shutdownNow();
    }

    private void emitJs(String fnName, String jsonPayload) {
        final String script = "window." + fnName + " && window." + fnName + "(" + jsonPayload + ");";
        activity.runOnUiThread(() -> {
            if (webView != null) webView.evaluateJavascript(script, null);
        });
    }

    // ------------------------------------------------------------------
    // Sole-Admin PBKDF2-HMAC-SHA256 Auth
    // ------------------------------------------------------------------
    private static String pbkdf2(String password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 100000, 256);
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] hash = skf.generateSecret(spec).getEncoded();
        return Base64.encodeToString(salt, Base64.NO_WRAP) + "$" + Base64.encodeToString(hash, Base64.NO_WRAP);
    }

    private boolean verifyHash(String password, String stored) {
        try {
            String[] parts = stored.split("\\$");
            if (parts.length != 2) return false;
            byte[] salt = Base64.decode(parts[0], Base64.NO_WRAP);
            String candidate = pbkdf2(password, salt);
            return MessageDigest.isEqual(
                candidate.getBytes(StandardCharsets.UTF_8),
                stored.getBytes(StandardCharsets.UTF_8)
            );
        } catch (Exception e) {
            return false;
        }
    }

    @JavascriptInterface
    public String getAuthStatus() {
        try {
            JSONObject obj = new JSONObject();
            obj.put("configured", prefs.contains(KEY_PW));
            long lockLeft = Math.max(0L, (prefs.getLong(KEY_LOCK, 0L) - System.currentTimeMillis()) / 1000L);
            obj.put("lockSecondsLeft", lockLeft);
            return obj.toString();
        } catch (Exception e) {
            return "{\"configured\":false,\"lockSecondsLeft\":0}";
        }
    }

    @JavascriptInterface
    public String setupPassword(String password) {
        try {
            JSONObject res = new JSONObject();
            if (prefs.contains(KEY_PW)) {
                res.put("ok", false);
                res.put("error", "Admin account already configured.");
                return res.toString();
            }
            if (password == null || password.length() < 6) {
                res.put("ok", false);
                res.put("error", "Password must be at least 6 characters.");
                return res.toString();
            }
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            prefs.edit().putString(KEY_PW, pbkdf2(password, salt)).putInt(KEY_FAILS, 0).putLong(KEY_LOCK, 0L).apply();
            res.put("ok", true);
            return res.toString();
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    @JavascriptInterface
    public String verifyPassword(String password) {
        try {
            JSONObject res = new JSONObject();
            long now = System.currentTimeMillis();
            long lockUntil = prefs.getLong(KEY_LOCK, 0L);
            if (lockUntil > now) {
                res.put("ok", false);
                res.put("lockSecondsLeft", (lockUntil - now) / 1000L);
                res.put("error", "Locked out temporarily.");
                return res.toString();
            }
            String stored = prefs.getString(KEY_PW, null);
            if (stored != null && verifyHash(password == null ? "" : password, stored)) {
                prefs.edit().putInt(KEY_FAILS, 0).putLong(KEY_LOCK, 0L).apply();
                res.put("ok", true);
                return res.toString();
            }
            int fails = prefs.getInt(KEY_FAILS, 0) + 1;
            long newLock = 0L;
            if (fails >= 5) {
                newLock = now + 120_000L;
                fails = 0;
            }
            prefs.edit().putInt(KEY_FAILS, fails).putLong(KEY_LOCK, newLock).apply();
            res.put("ok", false);
            res.put("fails", fails);
            res.put("lockSecondsLeft", newLock > now ? 120 : 0);
            return res.toString();
        } catch (Exception e) {
            return "{\"ok\":false}";
        }
    }

    @JavascriptInterface
    public String changePassword(String oldPw, String newPw) {
        try {
            JSONObject res = new JSONObject();
            String stored = prefs.getString(KEY_PW, null);
            if (stored == null || !verifyHash(oldPw == null ? "" : oldPw, stored)) {
                res.put("ok", false);
                res.put("error", "Current password is incorrect.");
                return res.toString();
            }
            if (newPw == null || newPw.length() < 6) {
                res.put("ok", false);
                res.put("error", "New password must be at least 6 characters.");
                return res.toString();
            }
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            prefs.edit().putString(KEY_PW, pbkdf2(newPw, salt)).apply();
            res.put("ok", true);
            return res.toString();
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    // ------------------------------------------------------------------
    // App State Persistence
    // ------------------------------------------------------------------
    @JavascriptInterface
    public void saveStateJson(String json) {
        prefs.edit().putString(KEY_STATE, json).apply();
    }

    @JavascriptInterface
    public String loadStateJson() {
        return prefs.getString(KEY_STATE, "");
    }

    // ------------------------------------------------------------------
    // Real Wi-Fi & Router Auto-Detection (works on ANY router)
    // ------------------------------------------------------------------
    private static String intToIp(int ip) {
        return String.format(Locale.US, "%d.%d.%d.%d",
            (ip & 0xff), (ip >> 8 & 0xff), (ip >> 16 & 0xff), (ip >> 24 & 0xff));
    }

    @JavascriptInterface
    public String getWifiInfo() {
        JSONObject out = new JSONObject();
        try {
            WifiManager wm = (WifiManager) activity.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            ConnectivityManager cm = (ConnectivityManager) activity.getSystemService(Context.CONNECTIVITY_SERVICE);
            boolean wifiConnected = false;
            String gatewayIp = "";
            String phoneIp = "";
            JSONArray dnsArr = new JSONArray();

            if (cm != null) {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                    wifiConnected = caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
                    LinkProperties lp = cm.getLinkProperties(active);
                    if (lp != null) {
                        for (InetAddress dns : lp.getDnsServers()) {
                            dnsArr.put(dns.getHostAddress());
                        }
                        if (lp.getRoutes() != null) {
                            for (android.net.RouteInfo ri : lp.getRoutes()) {
                                if (ri.isDefaultRoute() && ri.getGateway() instanceof Inet4Address) {
                                    gatewayIp = ri.getGateway().getHostAddress();
                                    break;
                                }
                            }
                        }
                        if (lp.getLinkAddresses() != null) {
                            for (android.net.LinkAddress la : lp.getLinkAddresses()) {
                                if (la.getAddress() instanceof Inet4Address) {
                                    phoneIp = la.getAddress().getHostAddress();
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            String ssid = "";
            String bssid = "";
            int rssi = 0;
            int linkSpeed = 0;
            int freq = 0;

            if (wm != null) {
                DhcpInfo dhcp = wm.getDhcpInfo();
                if (dhcp != null) {
                    if (gatewayIp.isEmpty() && dhcp.gateway != 0) gatewayIp = intToIp(dhcp.gateway);
                    if (phoneIp.isEmpty() && dhcp.ipAddress != 0) phoneIp = intToIp(dhcp.ipAddress);
                }
                WifiInfo info = wm.getConnectionInfo();
                if (info != null) {
                    ssid = info.getSSID() != null ? info.getSSID().replace("\"", "") : "";
                    if ("<unknown ssid>".equalsIgnoreCase(ssid)) ssid = "";
                    bssid = info.getBSSID() != null ? info.getBSSID() : "";
                    rssi = info.getRssi();
                    linkSpeed = info.getLinkSpeed();
                    freq = info.getFrequency();
                    if (phoneIp.isEmpty() && info.getIpAddress() != 0) phoneIp = intToIp(info.getIpAddress());
                }
            }

            String subnet = "";
            if (!phoneIp.isEmpty() && phoneIp.contains(".")) {
                subnet = phoneIp.substring(0, phoneIp.lastIndexOf("."));
            } else if (!gatewayIp.isEmpty() && gatewayIp.contains(".")) {
                subnet = gatewayIp.substring(0, gatewayIp.lastIndexOf("."));
            }

            out.put("connected", wifiConnected && !phoneIp.isEmpty());
            out.put("ssid", ssid);
            out.put("bssid", bssid);
            out.put("phoneIp", phoneIp);
            out.put("gatewayIp", gatewayIp.isEmpty() ? "192.168.1.1" : gatewayIp);
            out.put("gatewayDetected", !gatewayIp.isEmpty());
            out.put("subnet", subnet);
            out.put("rssiDbm", rssi);
            out.put("linkSpeedMbps", linkSpeed);
            out.put("frequencyMhz", freq);
            out.put("band", freq >= 4900 ? "5 GHz" : (freq >= 2400 ? "2.4 GHz" : ""));
            out.put("dns", dnsArr);
            out.put("locationGranted", activity.hasLocationPermission());
            out.put("sdkInt", Build.VERSION.SDK_INT);
        } catch (Exception e) {
            try { out.put("error", e.getMessage()); } catch (Exception ignored) {}
        }
        return out.toString();
    }

    @JavascriptInterface
    public void requestLocationPermission() {
        activity.runOnUiThread(activity::requestLocation);
    }

    // ------------------------------------------------------------------
    // Real Multi-Threaded LAN Subnet Scanner (no root, no exploits)
    // ------------------------------------------------------------------
    private Map<String, String> readArpTableSafely() {
        Map<String, String> map = new HashMap<>();
        try (BufferedReader br = new BufferedReader(new FileReader("/proc/net/arp"))) {
            String line = br.readLine(); // skip header
            while ((line = br.readLine()) != null) {
                String[] parts = line.trim().split("\\s+");
                if (parts.length >= 4 && !"0x0".equals(parts[2]) && !"00:00:00:00:00:00".equals(parts[3])) {
                    map.put(parts[0], parts[3].toUpperCase(Locale.US));
                }
            }
        } catch (Exception ignored) {
            // Android 10+ SELinux restricts /proc/net/arp; gracefully ignored
        }
        return map;
    }

    private boolean tcpOpen(String ip, int port, int timeoutMs) {
        try (java.net.Socket s = new java.net.Socket()) {
            s.connect(new InetSocketAddress(ip, port), timeoutMs);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private String guessHint(String ip, String gateway, String phoneIp, List<Integer> openPorts) {
        if (ip.equals(gateway)) return "router";
        if (ip.equals(phoneIp)) return "this_phone";
        if (openPorts.contains(554)) return "camera";
        if (openPorts.contains(9100)) return "printer";
        if (openPorts.contains(445) || openPorts.contains(22)) return "pc";
        if (openPorts.contains(80) || openPorts.contains(443) || openPorts.contains(8080)) return "web";
        return "device";
    }

    @JavascriptInterface
    public void scanLan(final String callbackName) {
        executor.execute(() -> {
            try {
                JSONObject info = new JSONObject(getWifiInfo());
                String subnet = info.optString("subnet", "");
                String gateway = info.optString("gatewayIp", "192.168.1.1");
                String phoneIp = info.optString("phoneIp", "");
                if (subnet.isEmpty()) {
                    emitJs(callbackName, "{\"done\":true,\"error\":\"not_on_wifi\",\"devices\":[]}");
                    return;
                }

                Map<String, String> arp = readArpTableSafely();
                List<JSONObject> found = Collections.synchronizedList(new ArrayList<>());
                ExecutorService pool = Executors.newFixedThreadPool(32);
                AtomicInteger doneCount = new AtomicInteger(0);
                int[] probePorts = {80, 443, 8080, 53, 22, 445, 554, 9100};

                for (int i = 1; i <= 254; i++) {
                    final String ip = subnet + "." + i;
                    pool.execute(() -> {
                        try {
                            boolean isSelf = ip.equals(phoneIp);
                            boolean isGw = ip.equals(gateway);
                            long probeMs = 0;
                            boolean reachable = isSelf;
                            List<Integer> openPorts = new ArrayList<>();

                            if (!isSelf) {
                                if (isGw) {
                                    for (int p : new int[]{80, 443, 53}) {
                                        long tp = System.currentTimeMillis();
                                        if (tcpOpen(ip, p, 300)) {
                                            if (probeMs == 0) probeMs = Math.max(1, System.currentTimeMillis() - tp);
                                            reachable = true;
                                            openPorts.add(p);
                                        }
                                    }
                                    if (!reachable) {
                                        long tp = System.currentTimeMillis();
                                        try { reachable = InetAddress.getByName(ip).isReachable(350); } catch (Exception ignored) {}
                                        if (reachable) probeMs = Math.max(1, System.currentTimeMillis() - tp);
                                    }
                                } else {
                                    long tp = System.currentTimeMillis();
                                    try {
                                        reachable = InetAddress.getByName(ip).isReachable(280);
                                        if (reachable) probeMs = Math.max(1, System.currentTimeMillis() - tp);
                                    } catch (Exception ignored) {}
                                    if (!reachable) {
                                        for (int p : new int[]{80, 443, 53, 445}) {
                                            long tPort = System.currentTimeMillis();
                                            if (tcpOpen(ip, p, 180)) {
                                                probeMs = Math.max(1, System.currentTimeMillis() - tPort);
                                                reachable = true;
                                                openPorts.add(p);
                                                break;
                                            }
                                        }
                                    } else {
                                        for (int p : probePorts) {
                                            if (tcpOpen(ip, p, 120)) openPorts.add(p);
                                        }
                                    }
                                }
                            }

                            if (reachable || isGw) {
                                int ms = isSelf ? 0 : (int) Math.max(0, probeMs);
                                String hostname = "";
                                try {
                                    String hn = InetAddress.getByName(ip).getCanonicalHostName();
                                    if (hn != null && !hn.equals(ip)) hostname = hn;
                                } catch (Exception ignored) {}

                                JSONObject dev = new JSONObject();
                                dev.put("ip", ip);
                                dev.put("mac", arp.containsKey(ip) ? arp.get(ip) : "");
                                dev.put("hostname", hostname);
                                dev.put("latencyMs", ms);
                                dev.put("hint", guessHint(ip, gateway, phoneIp, openPorts));
                                dev.put("isGateway", isGw);
                                dev.put("isSelf", isSelf);
                                JSONArray pa = new JSONArray();
                                for (int p : openPorts) pa.put(p);
                                dev.put("ports", pa);
                                found.add(dev);
                            }
                        } catch (Exception ignored) {
                        } finally {
                            int c = doneCount.incrementAndGet();
                            if (c % 25 == 0 || c == 254) {
                                try {
                                    JSONObject prog = new JSONObject();
                                    prog.put("done", false);
                                    prog.put("progress", (int) Math.round((c * 100.0) / 254.0));
                                    prog.put("foundCount", found.size());
                                    emitJs(callbackName, prog.toString());
                                } catch (Exception ignored) {}
                            }
                        }
                    });
                }

                pool.shutdown();
                pool.awaitTermination(25, TimeUnit.SECONDS);

                found.sort((a, b) -> {
                    boolean ga = a.optBoolean("isGateway"), gb = b.optBoolean("isGateway");
                    if (ga != gb) return ga ? -1 : 1;
                    boolean sa = a.optBoolean("isSelf"), sb = b.optBoolean("isSelf");
                    if (sa != sb) return sa ? -1 : 1;
                    String[] pa = a.optString("ip").split("\\.");
                    String[] pb = b.optString("ip").split("\\.");
                    try {
                        return Integer.compare(Integer.parseInt(pa[3]), Integer.parseInt(pb[3]));
                    } catch (Exception e) {
                        return 0;
                    }
                });

                JSONObject res = new JSONObject();
                res.put("done", true);
                res.put("progress", 100);
                res.put("arpVisible", !arp.isEmpty());
                JSONArray arr = new JSONArray();
                for (JSONObject o : found) arr.put(o);
                res.put("devices", arr);
                emitJs(callbackName, res.toString());
            } catch (Exception e) {
                emitJs(callbackName, "{\"done\":true,\"error\":\"scan_failed\",\"devices\":[]}");
            }
        });
    }

    // ------------------------------------------------------------------
    // Real Diagnostics & Speed Test
    // ------------------------------------------------------------------
    @JavascriptInterface
    public void runDiagnostics(final String gatewayIp, final String callbackName) {
        executor.execute(() -> {
            try {
                String gw = (gatewayIp == null || gatewayIp.isEmpty()) ? "192.168.1.1" : gatewayIp;
                JSONArray arr = new JSONArray();
                String[][] targets = {
                    {gw, "GATEWAY", "80"},
                    {"1.1.1.1", "DNS", "53"},
                    {"8.8.8.8", "INTERNET", "53"}
                };
                for (String[] t : targets) {
                    long t0 = System.currentTimeMillis();
                    boolean ok = tcpOpen(t[0], Integer.parseInt(t[2]), 1500);
                    if (!ok && "GATEWAY".equals(t[1])) {
                        try { ok = InetAddress.getByName(t[0]).isReachable(1200); } catch (Exception ignored) {}
                    }
                    int ms = (int) Math.max(1, System.currentTimeMillis() - t0);
                    JSONObject o = new JSONObject();
                    o.put("target", t[0]);
                    o.put("role", t[1]);
                    o.put("reachable", ok);
                    o.put("latencyMs", ok ? ms : -1);
                    arr.put(o);
                }
                JSONObject res = new JSONObject();
                res.put("ok", true);
                res.put("checks", arr);
                emitJs(callbackName, res.toString());
            } catch (Exception e) {
                emitJs(callbackName, "{\"ok\":false,\"checks\":[]}");
            }
        });
    }

    @JavascriptInterface
    public void runSpeedTest(final String gatewayIp, final String callbackName) {
        executor.execute(() -> {
            try {
                // Measure real latency to 1.1.1.1
                long p0 = System.currentTimeMillis();
                boolean pingOk = tcpOpen("1.1.1.1", 443, 2500);
                int pingMs = pingOk ? (int) Math.max(1, System.currentTimeMillis() - p0) : -1;

                // Measure real download throughput (~3 MB from Cloudflare public speed endpoint)
                double downMbps = 0.0;
                boolean realDl = false;
                String err = "";
                try {
                    URL url = new URL("https://speed.cloudflare.com/__down?bytes=3000000");
                    HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                    conn.setConnectTimeout(5000);
                    conn.setReadTimeout(12000);
                    conn.setRequestProperty("User-Agent", "NetGuard-Admin/1.0");
                    long startNs = System.nanoTime();
                    long totalBytes = 0;
                    try (InputStream is = conn.getInputStream()) {
                        byte[] buf = new byte[16384];
                        int n;
                        while ((n = is.read(buf)) != -1) {
                            totalBytes += n;
                        }
                    }
                    double sec = Math.max(0.05, (System.nanoTime() - startNs) / 1_000_000_000.0);
                    if (totalBytes > 100000) {
                        downMbps = Math.round(((totalBytes * 8.0) / sec / 1_000_000.0) * 10.0) / 10.0;
                        realDl = true;
                    }
                    conn.disconnect();
                } catch (Exception ex) {
                    err = ex.getMessage() != null ? ex.getMessage() : "download_failed";
                }

                JSONObject res = new JSONObject();
                res.put("ok", realDl);
                res.put("downMbps", downMbps);
                res.put("pingMs", pingMs);
                res.put("realMeasurement", realDl);
                res.put("error", err);
                emitJs(callbackName, res.toString());
            } catch (Exception e) {
                emitJs(callbackName, "{\"ok\":false,\"error\":\"speedtest_failed\"}");
            }
        });
    }

    // ------------------------------------------------------------------
    // Real Wake-on-LAN UDP Magic Packet
    // ------------------------------------------------------------------
    @JavascriptInterface
    public String sendWakeOnLan(String mac) {
        try {
            if (mac == null) return "{\"ok\":false,\"error\":\"Missing MAC\"}";
            String clean = mac.replace(":", "").replace("-", "").trim().toUpperCase(Locale.US);
            if (!clean.matches("^[0-9A-F]{12}$")) {
                return "{\"ok\":false,\"error\":\"Invalid MAC address\"}";
            }
            byte[] macBytes = new byte[6];
            for (int i = 0; i < 6; i++) {
                macBytes[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
            }
            byte[] packet = new byte[6 + 16 * 6];
            for (int i = 0; i < 6; i++) packet[i] = (byte) 0xFF;
            for (int i = 6; i < packet.length; i += 6) System.arraycopy(macBytes, 0, packet, i, 6);

            try (DatagramSocket sock = new DatagramSocket()) {
                sock.setBroadcast(true);
                InetAddress bcast = InetAddress.getByName("255.255.255.255");
                sock.send(new DatagramPacket(packet, packet.length, bcast, 9));
            }
            return "{\"ok\":true}";
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    // ------------------------------------------------------------------
    // Pluggable Direct Router Drivers (ZTE H188A / MikroTik / OpenWrt)
    // ------------------------------------------------------------------
    private String currentGatewayIp() {
        try {
            JSONObject wifi = new JSONObject(getWifiInfo());
            String gw = wifi.optString("gatewayIp", "192.168.1.1").trim();
            return gw.isEmpty() ? "192.168.1.1" : gw;
        } catch (Exception e) {
            return "192.168.1.1";
        }
    }

    private String currentGatewayKey() {
        try {
            JSONObject wifi = new JSONObject(getWifiInfo());
            String ssid = wifi.optString("ssid", "").trim();
            String gw = wifi.optString("gatewayIp", "192.168.1.1").trim();
            if (gw.isEmpty()) gw = "192.168.1.1";
            return ssid.isEmpty() ? gw : (gw + "_" + ssid);
        } catch (Exception e) {
            return "192.168.1.1";
        }
    }

    @JavascriptInterface
    public String getRouterProfile() {
        try {
            String key = currentGatewayKey();
            String gwIp = currentGatewayIp();
            RouterModels.RouterCredentials c = credStore.loadProfile(key, gwIp);
            RouterDriver d = driverManager.get(c.driverId);
            JSONObject o = new JSONObject();
            o.put("gatewayKey", key);
            o.put("gatewayIp", gwIp);
            o.put("driverId", c.driverId);
            o.put("baseUrl", c.baseUrl);
            o.put("username", c.username);
            o.put("hasPassword", c.password != null && !c.password.isEmpty());
            o.put("trustLocalCert", c.trustLocalCert);
            o.put("supportsDirectDevices", d != null && d.supportsDirectDevices());
            o.put("supportsBlock", d != null && d.supportsBlock());
            o.put("supportsSpeedLimit", d != null && d.supportsSpeedLimit());
            o.put("supportsReboot", d != null && d.supportsReboot());
            return o.toString();
        } catch (Exception e) {
            return "{\"driverId\":\"universal_web\",\"hasPassword\":false}";
        }
    }

    @JavascriptInterface
    public String saveRouterProfile(String json) {
        try {
            JSONObject in = new JSONObject(json);
            String key = currentGatewayKey();
            String gwIp = currentGatewayIp();
            RouterModels.RouterCredentials cur = credStore.loadProfile(key, gwIp);
            cur.gatewayKey = key;
            cur.driverId = in.optString("driverId", cur.driverId);
            String rawUrl = in.optString("baseUrl", cur.baseUrl).trim();
            if (rawUrl.isEmpty() || (rawUrl.contains(key) && !key.equals(gwIp))) {
                rawUrl = "https://" + gwIp;
            } else if (!rawUrl.startsWith("http://") && !rawUrl.startsWith("https://")) {
                rawUrl = "https://" + rawUrl;
            }
            cur.baseUrl = rawUrl.replaceAll("/+$", "");
            cur.username = in.optString("username", cur.username).trim();
            cur.trustLocalCert = in.optBoolean("trustLocalCert", true);
            String pw = in.optString("password", "");
            if (!pw.isEmpty()) cur.password = pw;
            boolean ok = credStore.saveProfile(cur);
            return "{\"ok\":" + ok + "}";
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    @JavascriptInterface
    public void clearRouterProfile() {
        credStore.clearProfile(currentGatewayKey());
    }

    @JavascriptInterface
    public void detectRouterModel(final String callbackName) {
        executor.execute(() -> {
            try {
                JSONObject wifi = new JSONObject(getWifiInfo());
                String gw = wifi.optString("gatewayIp", "192.168.1.1");
                RouterModels.RouterResult r = driverManager.detectModel(gw, true);
                emitJs(callbackName, r.toJson().toString());
            } catch (Exception e) {
                emitJs(callbackName, RouterModels.RouterResult.fail("Auto-detect failed").toJson().toString());
            }
        });
    }

    @JavascriptInterface
    public void routerSyncDevices(final String callbackName) {
        executor.execute(() -> {
            try {
                RouterModels.RouterCredentials c = credStore.loadProfile(currentGatewayKey(), currentGatewayIp());
                RouterDriver d = driverManager.get(c.driverId);
                if (d == null) {
                    emitJs(callbackName, RouterModels.RouterResult.fail("Select a direct router driver first (ZTE H188A / MikroTik / OpenWrt).").toJson().toString());
                    return;
                }
                RouterModels.RouterResult res = d.testAndSync(c);
                emitJs(callbackName, res.toJson().toString());
            } catch (Exception e) {
                emitJs(callbackName, RouterModels.RouterResult.fail("Sync failed: " + e.getMessage()).toJson().toString());
            }
        });
    }

    @JavascriptInterface
    public void routerSetBlocked(final String mac, final String ip, final String name, final boolean blocked, final String callbackName) {
        executor.execute(() -> {
            try {
                JSONObject wifi = new JSONObject(getWifiInfo());
                String phoneIp = wifi.optString("phoneIp", "");
                if (blocked && !phoneIp.isEmpty() && phoneIp.equals(ip)) {
                    emitJs(callbackName, RouterModels.RouterResult.fail("Blocked refused: cannot disconnect your own phone!").toJson().toString());
                    return;
                }
                RouterModels.RouterCredentials c = credStore.loadProfile(currentGatewayKey(), currentGatewayIp());
                RouterDriver d = driverManager.get(c.driverId);
                if (d == null || !d.supportsBlock()) {
                    emitJs(callbackName, RouterModels.RouterResult.fail("Active router profile does not support one-tap blocking.").toJson().toString());
                    return;
                }
                RouterModels.RouterResult res = d.setBlocked(c, mac, ip, name, blocked);
                emitJs(callbackName, res.toJson().toString());
            } catch (Exception e) {
                emitJs(callbackName, RouterModels.RouterResult.fail("Action failed: " + e.getMessage()).toJson().toString());
            }
        });
    }

    @JavascriptInterface
    public void routerSetSpeedLimit(final String mac, final String ip, final double downMbps, final double upMbps, final String callbackName) {
        executor.execute(() -> {
            try {
                RouterModels.RouterCredentials c = credStore.loadProfile(currentGatewayKey(), currentGatewayIp());
                RouterDriver d = driverManager.get(c.driverId);
                if (d == null || !d.supportsSpeedLimit()) {
                    emitJs(callbackName, RouterModels.RouterResult.fail("Speed limit requires MikroTik RouterOS or router QoS page.").toJson().toString());
                    return;
                }
                RouterModels.RouterResult res = d.setSpeedLimit(c, mac, ip, downMbps, upMbps);
                emitJs(callbackName, res.toJson().toString());
            } catch (Exception e) {
                emitJs(callbackName, RouterModels.RouterResult.fail("Speed limit failed: " + e.getMessage()).toJson().toString());
            }
        });
    }

    @JavascriptInterface
    public void routerReboot(final String callbackName) {
        executor.execute(() -> {
            try {
                RouterModels.RouterCredentials c = credStore.loadProfile(currentGatewayKey(), currentGatewayIp());
                RouterDriver d = driverManager.get(c.driverId);
                if (d == null || !d.supportsReboot()) {
                    emitJs(callbackName, RouterModels.RouterResult.fail("Active router profile does not support direct reboot.").toJson().toString());
                    return;
                }
                RouterModels.RouterResult res = d.reboot(c);
                emitJs(callbackName, res.toJson().toString());
            } catch (Exception e) {
                emitJs(callbackName, RouterModels.RouterResult.fail("Reboot failed: " + e.getMessage()).toJson().toString());
            }
        });
    }

    @JavascriptInterface
    public void testRouterApi(final String mode, final String baseUrl, final String user, final String pass, final String callbackName) {
        executor.execute(() -> {
            try {
                RouterModels.RouterCredentials c = new RouterModels.RouterCredentials();
                c.driverId = mode;
                c.baseUrl = baseUrl;
                c.username = user;
                c.password = pass;
                c.trustLocalCert = true;
                RouterDriver d = driverManager.get(mode);
                if (d == null) {
                    emitJs(callbackName, RouterModels.RouterResult.fail("Unsupported driver").toJson().toString());
                    return;
                }
                emitJs(callbackName, d.testAndSync(c).toJson().toString());
            } catch (Exception e) {
                emitJs(callbackName, RouterModels.RouterResult.fail("Connect failed").toJson().toString());
            }
        });
    }

    @JavascriptInterface
    public void routerDiagnose(final String callbackName) {
        executor.execute(() -> {
            try {
                RouterModels.RouterCredentials c = credStore.loadProfile(currentGatewayKey(), currentGatewayIp());
                RouterDriver d = driverManager.get(c.driverId);
                if (d == null) {
                    emitJs(callbackName, RouterModels.RouterResult.fail("Select a direct router driver first (ZTE H188A / MikroTik / OpenWrt).").toJson().toString());
                    return;
                }
                RouterModels.RouterResult res = d.diagnose(c);
                emitJs(callbackName, res.toJson().toString());
            } catch (Exception e) {
                emitJs(callbackName, RouterModels.RouterResult.fail("Diagnostics failed: " + e.getMessage()).toJson().toString());
            }
        });
    }

    // ------------------------------------------------------------------
    // In-App Update Checker & Installer (GitHub Releases + SHA-256 check)
    // ------------------------------------------------------------------
    private static final String UPDATE_REPO = "ahmednasser96ai/netguard-admin";
    private static final String UPDATE_TOKEN_KEY = "github_update_pat";
    private static final String RELEASES_PAGE = "https://github.com/" + UPDATE_REPO + "/releases";

    private static int[] parseSemver(String v) {
        String clean = (v == null ? "0" : v.trim()).replaceFirst("^[vV]", "");
        int dash = clean.indexOf('-');
        if (dash > 0) clean = clean.substring(0, dash);
        String[] parts = clean.split("\\.");
        int[] out = new int[]{0, 0, 0};
        for (int i = 0; i < Math.min(3, parts.length); i++) {
            try { out[i] = Integer.parseInt(parts[i].replaceAll("[^0-9]", "")); } catch (Exception ignored) {}
        }
        return out;
    }

    private static boolean isNewerVersion(String remote, String current) {
        int[] r = parseSemver(remote);
        int[] c = parseSemver(current);
        for (int i = 0; i < 3; i++) {
            if (r[i] != c[i]) return r[i] > c[i];
        }
        return false;
    }

    private static boolean isAllowedUpdateHost(String host) {
        if (host == null) return false;
        String h = host.toLowerCase(Locale.US);
        return "api.github.com".equals(h)
            || "github.com".equals(h)
            || "raw.githubusercontent.com".equals(h)
            || h.endsWith(".githubusercontent.com");
    }

    private static String readAllUtf8(InputStream is) throws Exception {
        if (is == null) return "";
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        is.close();
        return bos.toString("UTF-8");
    }

    @JavascriptInterface
    public String getUpdateInfo() {
        JSONObject out = new JSONObject();
        try {
            android.content.pm.PackageInfo pi = activity.getPackageManager().getPackageInfo(activity.getPackageName(), 0);
            long vc = Build.VERSION.SDK_INT >= 28 ? pi.getLongVersionCode() : pi.versionCode;
            out.put("versionName", pi.versionName);
            out.put("versionCode", vc);
            out.put("repo", UPDATE_REPO);
            out.put("releasesPage", RELEASES_PAGE);
            out.put("hasToken", credStore.hasSecret(UPDATE_TOKEN_KEY));
            boolean canInstall = Build.VERSION.SDK_INT < 26 || activity.getPackageManager().canRequestPackageInstalls();
            out.put("canInstall", canInstall);
        } catch (Exception e) {
            try {
                out.put("versionName", "2.0.0");
                out.put("versionCode", 6);
                out.put("repo", UPDATE_REPO);
                out.put("releasesPage", RELEASES_PAGE);
                out.put("hasToken", false);
                out.put("canInstall", false);
            } catch (Exception ignored) {}
        }
        return out.toString();
    }

    @JavascriptInterface
    public String saveUpdateToken(String token) {
        boolean ok = credStore.saveSecret(UPDATE_TOKEN_KEY, token);
        try {
            JSONObject out = new JSONObject();
            out.put("ok", ok);
            out.put("hasToken", credStore.hasSecret(UPDATE_TOKEN_KEY));
            return out.toString();
        } catch (Exception e) {
            return "{\"ok\":" + ok + "}";
        }
    }

    private HttpURLConnection openUpdateConn(String urlStr, String accept, String token) throws Exception {
        String cur = urlStr;
        for (int hop = 0; hop < 5; hop++) {
            URL u = new URL(cur);
            if (!"https".equalsIgnoreCase(u.getProtocol()) || !isAllowedUpdateHost(u.getHost())) {
                throw new SecurityException("Blocked untrusted update host.");
            }
            HttpURLConnection conn = (HttpURLConnection) u.openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(20000);
            conn.setRequestProperty("User-Agent", "NetGuard-Admin/2.0.0");
            if (accept != null && !accept.isEmpty()) conn.setRequestProperty("Accept", accept);
            if (token != null && !token.isEmpty() && "api.github.com".equalsIgnoreCase(u.getHost())) {
                conn.setRequestProperty("Authorization", "Bearer " + token);
            }
            int code = conn.getResponseCode();
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                String loc = conn.getHeaderField("Location");
                conn.disconnect();
                if (loc == null || loc.isEmpty()) throw new IllegalStateException("Redirect without Location");
                cur = new URL(u, loc).toString();
                continue;
            }
            return conn;
        }
        throw new IllegalStateException("Too many update redirects");
    }

    private static final String LATEST_MANIFEST_URL = "https://raw.githubusercontent.com/" + UPDATE_REPO + "/main/releases/latest.json";

    @JavascriptInterface
    public void checkForUpdate(final String callbackName) {
        executor.execute(() -> {
            JSONObject out = new JSONObject();
            try {
                String currentVer = new JSONObject(getUpdateInfo()).optString("versionName", "2.0.0");
                String token = credStore.loadSecret(UPDATE_TOKEN_KEY);

                // 1) Primary: raw.githubusercontent.com manifest (no 60/hr IP API rate limit, works well on ISP CGNAT)
                try {
                    HttpURLConnection mc = openUpdateConn(
                        LATEST_MANIFEST_URL + "?t=" + System.currentTimeMillis(),
                        "application/json",
                        null
                    );
                    mc.setRequestProperty("Cache-Control", "no-cache");
                    int mcode = mc.getResponseCode();
                    if (mcode == 200) {
                        JSONObject man = new JSONObject(readAllUtf8(mc.getInputStream()));
                        mc.disconnect();
                        String tag = man.optString("tag", man.optString("version", "")).trim();
                        String dlUrl = man.optString("apkUrl", "").trim();
                        if (!tag.isEmpty() && !dlUrl.isEmpty()) {
                            boolean newer = isNewerVersion(tag, currentVer);
                            out.put("ok", true);
                            out.put("currentVersion", currentVer);
                            out.put("latestTag", tag);
                            out.put("updateAvailable", newer);
                            out.put("fileName", man.optString("fileName", "NetGuard-Admin-" + tag + ".apk"));
                            out.put("downloadUrl", dlUrl);
                            out.put("isApiRaw", false);
                            out.put("sha256", man.optString("sha256", ""));
                            out.put("releaseUrl", man.optString("releaseUrl", RELEASES_PAGE));
                            out.put("releasesPage", RELEASES_PAGE);
                            out.put("notes", man.optString("notes", ""));
                            out.put("message", newer
                                ? ("Update available: " + tag + " (installed: v" + currentVer + ")")
                                : ("You are on the latest version (v" + currentVer + ")."));
                            emitJs(callbackName, out.toString());
                            return;
                        }
                    } else {
                        mc.disconnect();
                    }
                } catch (Exception ignored) {}

                // 2) Fallback: GitHub REST API releases/latest
                HttpURLConnection conn = openUpdateConn(
                    "https://api.github.com/repos/" + UPDATE_REPO + "/releases/latest",
                    "application/vnd.github+json",
                    token
                );
                int code = conn.getResponseCode();
                if (code == 401 || code == 403 || code == 404) {
                    String rem = conn.getHeaderField("X-RateLimit-Remaining");
                    conn.disconnect();
                    boolean rateLimited = code == 403 && "0".equals(rem);
                    out.put("ok", false);
                    out.put("isPrivate", !rateLimited);
                    out.put("currentVersion", currentVer);
                    out.put("releasesPage", RELEASES_PAGE);
                    out.put("message", rateLimited
                        ? "GitHub API rate limit reached on this IP. Try again later or tap Open Releases."
                        : (token.isEmpty()
                            ? "Repository is private (HTTP " + code + "). Make the GitHub repo public or save a read-only GitHub token below — or tap Open Releases."
                            : "GitHub rejected the token or release not found (HTTP " + code + ")."));
                    emitJs(callbackName, out.toString());
                    return;
                }
                if (code != 200) {
                    conn.disconnect();
                    out.put("ok", false);
                    out.put("message", "Update check failed (HTTP " + code + ").");
                    emitJs(callbackName, out.toString());
                    return;
                }

                JSONObject rel = new JSONObject(readAllUtf8(conn.getInputStream()));
                conn.disconnect();

                String tag = rel.optString("tag_name", "").trim();
                String htmlUrl = rel.optString("html_url", RELEASES_PAGE);
                String body = rel.optString("body", "");
                boolean newer = !tag.isEmpty() && isNewerVersion(tag, currentVer);

                String downloadUrl = "";
                String fileName = "NetGuard-Admin-" + tag + ".apk";
                boolean isApiRaw = false;
                String sha256 = "";

                // 1) Prefer attached GitHub release APK asset if present
                JSONArray assets = rel.optJSONArray("assets");
                if (assets != null) {
                    for (int i = 0; i < assets.length(); i++) {
                        JSONObject a = assets.getJSONObject(i);
                        String nm = a.optString("name", "");
                        if (nm.toLowerCase(Locale.US).endsWith(".apk")) {
                            fileName = nm;
                            if (!token.isEmpty()) {
                                downloadUrl = a.optString("url", "");
                                isApiRaw = true;
                            } else {
                                downloadUrl = a.optString("browser_download_url", "");
                            }
                            break;
                        }
                    }
                }

                // 2) Fallback: APK stored inside repo at releases/<tag>/
                if (downloadUrl.isEmpty() && !tag.isEmpty()) {
                    try {
                        HttpURLConnection lc = openUpdateConn(
                            "https://api.github.com/repos/" + UPDATE_REPO + "/contents/releases/" + tag,
                            "application/vnd.github+json",
                            token
                        );
                        if (lc.getResponseCode() == 200) {
                            JSONArray files = new JSONArray(readAllUtf8(lc.getInputStream()));
                            String sumsUrl = "";
                            for (int i = 0; i < files.length(); i++) {
                                JSONObject f = files.getJSONObject(i);
                                String nm = f.optString("name", "");
                                if (nm.toLowerCase(Locale.US).endsWith(".apk")) {
                                    fileName = nm;
                                    downloadUrl = f.optString("url", "");
                                    isApiRaw = true;
                                } else if ("SHA256SUMS.txt".equalsIgnoreCase(nm)) {
                                    sumsUrl = f.optString("url", "");
                                }
                            }
                            if (!sumsUrl.isEmpty()) {
                                HttpURLConnection sc = openUpdateConn(sumsUrl, "application/vnd.github.raw", token);
                                if (sc.getResponseCode() == 200) {
                                    String sums = readAllUtf8(sc.getInputStream());
                                    java.util.regex.Matcher sm = java.util.regex.Pattern.compile("([0-9a-fA-F]{64})\\s+.*\\.apk").matcher(sums);
                                    if (sm.find()) sha256 = sm.group(1).toLowerCase(Locale.US);
                                }
                                sc.disconnect();
                            }
                        }
                        lc.disconnect();
                    } catch (Exception ignored) {}
                }

                if (sha256.isEmpty()) {
                    java.util.regex.Matcher bm = java.util.regex.Pattern.compile("SHA-256[^0-9a-fA-F]{0,12}([0-9a-fA-F]{64})").matcher(body);
                    if (bm.find()) sha256 = bm.group(1).toLowerCase(Locale.US);
                }

                out.put("ok", true);
                out.put("currentVersion", currentVer);
                out.put("latestTag", tag);
                out.put("updateAvailable", newer);
                out.put("fileName", fileName);
                out.put("downloadUrl", downloadUrl);
                out.put("isApiRaw", isApiRaw);
                out.put("sha256", sha256);
                out.put("releaseUrl", htmlUrl);
                out.put("notes", body.length() > 350 ? body.substring(0, 350) + "..." : body);
                out.put("message", newer
                    ? ("Update available: " + tag + " (installed: v" + currentVer + ")")
                    : ("You are on the latest version (v" + currentVer + ")."));
                emitJs(callbackName, out.toString());
            } catch (Exception e) {
                try {
                    out.put("ok", false);
                    out.put("releasesPage", RELEASES_PAGE);
                    out.put("message", "Update check failed: " + (e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName()));
                } catch (Exception ignored) {}
                emitJs(callbackName, out.toString());
            }
        });
    }

    @JavascriptInterface
    public void downloadAndInstallUpdate(final String downloadUrl, final String fileName, final String expectedSha256, final boolean isApiRaw, final String callbackName) {
        executor.execute(() -> {
            java.io.File outFile = null;
            try {
                if (downloadUrl == null || downloadUrl.isEmpty()) {
                    emitJs(callbackName, "{\"done\":true,\"ok\":false,\"message\":\"Missing APK download URL.\"}");
                    return;
                }
                String safeName = (fileName == null ? "NetGuard-Admin-update.apk" : fileName).replaceAll("[^a-zA-Z0-9._-]", "_");
                if (!safeName.toLowerCase(Locale.US).endsWith(".apk")) safeName += ".apk";

                java.io.File dir = new java.io.File(activity.getCacheDir(), "updates");
                if (!dir.exists()) dir.mkdirs();
                // Clean old cached APKs
                java.io.File[] old = dir.listFiles();
                if (old != null) for (java.io.File f : old) if (f.getName().endsWith(".apk")) f.delete();
                outFile = new java.io.File(dir, safeName);

                String token = credStore.loadSecret(UPDATE_TOKEN_KEY);
                String accept = isApiRaw ? "application/octet-stream" : "*/*";
                if (isApiRaw && downloadUrl.contains("/contents/")) accept = "application/vnd.github.raw";

                HttpURLConnection conn = openUpdateConn(downloadUrl, accept, token);
                int code = conn.getResponseCode();
                if (code != 200) {
                    conn.disconnect();
                    emitJs(callbackName, "{\"done\":true,\"ok\":false,\"message\":\"Download failed (HTTP " + code + ").\"}");
                    return;
                }

                long total = conn.getContentLengthLong();
                long got = 0;
                int lastPct = -1;
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                try (InputStream is = conn.getInputStream();
                     java.io.FileOutputStream fos = new java.io.FileOutputStream(outFile)) {
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = is.read(buf)) != -1) {
                        fos.write(buf, 0, n);
                        md.update(buf, 0, n);
                        got += n;
                        if (total > 0) {
                            int pct = (int) Math.min(100, (got * 100L) / total);
                            if (pct != lastPct && (pct % 5 == 0 || pct == 100)) {
                                lastPct = pct;
                                emitJs(callbackName, "{\"done\":false,\"percent\":" + pct + "}");
                            }
                        }
                    }
                } finally {
                    conn.disconnect();
                }

                // Basic APK sanity checks (size + ZIP PK header)
                if (outFile.length() < 15000) {
                    outFile.delete();
                    emitJs(callbackName, "{\"done\":true,\"ok\":false,\"message\":\"Downloaded file is too small to be a valid APK.\"}");
                    return;
                }
                try (java.io.FileInputStream fis = new java.io.FileInputStream(outFile)) {
                    if (fis.read() != 0x50 || fis.read() != 0x4B) {
                        outFile.delete();
                        emitJs(callbackName, "{\"done\":true,\"ok\":false,\"message\":\"Downloaded file is not a valid APK archive.\"}");
                        return;
                    }
                }

                // Verify SHA-256 checksum if provided
                if (expectedSha256 != null && expectedSha256.trim().matches("^[0-9a-fA-F]{64}$")) {
                    StringBuilder hx = new StringBuilder();
                    for (byte b : md.digest()) hx.append(String.format(Locale.US, "%02x", b));
                    if (!hx.toString().equalsIgnoreCase(expectedSha256.trim())) {
                        outFile.delete();
                        emitJs(callbackName, "{\"done\":true,\"ok\":false,\"message\":\"SHA-256 integrity check failed! Update aborted.\"}");
                        return;
                    }
                }

                if (Build.VERSION.SDK_INT >= 26 && !activity.getPackageManager().canRequestPackageInstalls()) {
                    activity.runOnUiThread(() -> {
                        try {
                            Intent perm = new Intent(
                                android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                android.net.Uri.parse("package:" + activity.getPackageName())
                            );
                            activity.startActivity(perm);
                        } catch (Exception ignored) {}
                    });
                    emitJs(callbackName, "{\"done\":true,\"ok\":false,\"needsPermission\":true,\"message\":\"Allow 'Install unknown apps' for NetGuard Admin, then tap Download & Install again.\"}");
                    return;
                }

                final String installName = safeName;
                activity.runOnUiThread(() -> {
                    try {
                        android.net.Uri uri = android.net.Uri.parse("content://" + ApkFileProvider.AUTHORITY + "/" + installName);
                        Intent intent = new Intent(Intent.ACTION_VIEW);
                        intent.setDataAndType(uri, "application/vnd.android.package-archive");
                        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                        activity.startActivity(intent);
                    } catch (Exception e) {
                        emitJs(callbackName, "{\"done\":true,\"ok\":false,\"message\":\"Could not launch installer: " + e.getMessage() + "\"}");
                    }
                });
                emitJs(callbackName, "{\"done\":true,\"ok\":true,\"message\":\"Installer opened. Tap Update to finish.\"}");
            } catch (Exception e) {
                if (outFile != null && outFile.exists()) outFile.delete();
                JSONObject err = new JSONObject();
                try {
                    err.put("done", true);
                    err.put("ok", false);
                    err.put("message", "Download error: " + (e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName()));
                } catch (Exception ignored) {}
                emitJs(callbackName, err.toString());
            }
        });
    }

    @JavascriptInterface
    public void openExternalUrl(String url) {
        if (url == null || !url.startsWith("https://github.com/")) return;
        final String target = url;
        activity.runOnUiThread(() -> {
            try {
                activity.startActivity(new Intent(Intent.ACTION_VIEW, android.net.Uri.parse(target)));
            } catch (Exception ignored) {}
        });
    }

    // ------------------------------------------------------------------
    // Open Built-in Universal Router Admin Browser
    // ------------------------------------------------------------------
    @JavascriptInterface
    public void openRouterAdmin(String url) {
        if (url == null || (!url.startsWith("http://") && !url.startsWith("https://"))) {
            url = "http://192.168.1.1";
        }
        final String target = url;
        activity.runOnUiThread(() -> {
            Intent intent = new Intent(activity, RouterWebActivity.class);
            intent.putExtra(RouterWebActivity.EXTRA_URL, target);
            activity.startActivity(intent);
        });
    }

    @JavascriptInterface
    public void copyToClipboard(String text) {
        activity.runOnUiThread(() -> {
            ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("NetGuard", text == null ? "" : text));
        });
    }

    @JavascriptInterface
    public void shareText(String title, String content) {
        activity.runOnUiThread(() -> {
            Intent send = new Intent(Intent.ACTION_SEND);
            send.setType("text/plain");
            send.putExtra(Intent.EXTRA_SUBJECT, title);
            send.putExtra(Intent.EXTRA_TEXT, content);
            activity.startActivity(Intent.createChooser(send, title));
        });
    }
}
