package com.netguard.admin;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Pluggable router driver registry + passive model fingerprint auto-detection.
 * Never guesses or brute-forces passwords; reads only the public login HTML page.
 */
public class RouterDriverManager {
    private final Map<String, RouterDriver> drivers = new LinkedHashMap<>();

    public RouterDriverManager() {
        register(new ZteH188aDriver());
        register(new MikroTikDriver());
        register(new OpenWrtDriver());
    }

    private void register(RouterDriver d) {
        drivers.put(d.getId(), d);
    }

    public RouterDriver get(String id) {
        if (id == null) return null;
        return drivers.get(id.toLowerCase(Locale.US));
    }

    public RouterModels.RouterResult detectModel(String gatewayIp, boolean trustLocalCert) {
        String gw = (gatewayIp == null || gatewayIp.isEmpty()) ? "192.168.1.1" : gatewayIp.trim();
        String[] urls = {"https://" + gw, "http://" + gw};
        for (String url : urls) {
            try {
                LanHttpClient http = new LanHttpClient(trustLocalCert);
                LanHttpClient.Response r = http.get(url + "/", null, 3500);
                String body = (r.body == null ? "" : r.body).toLowerCase(Locale.US);

                if (body.contains("h188a") || body.contains("h168n") || body.contains("h288a") || body.contains("zxhn") || body.contains("login_token") || body.contains("zte")) {
                    RouterModels.RouterResult res = RouterModels.RouterResult.ok("Detected ZTE ZXHN router at " + url);
                    res.driverId = "zte_h188a";
                    res.modelHint = body.contains("h188a") ? "ZTE ZXHN H188A" : (body.contains("h168n") ? "ZTE ZXHN H168N" : "ZTE ZXHN");
                    return res;
                }
                if (body.contains("routeros") || body.contains("mikrotik") || body.contains("webfig")) {
                    RouterModels.RouterResult res = RouterModels.RouterResult.ok("Detected MikroTik RouterOS at " + url);
                    res.driverId = "mikrotik";
                    res.modelHint = "MikroTik RouterOS";
                    return res;
                }
                if (body.contains("luci") || body.contains("openwrt")) {
                    RouterModels.RouterResult res = RouterModels.RouterResult.ok("Detected OpenWrt LuCI at " + url);
                    res.driverId = "openwrt";
                    res.modelHint = "OpenWrt";
                    return res;
                }
                if (r.code >= 200 && r.code < 400 && !body.isEmpty()) {
                    String hint = "Generic Router";
                    if (body.contains("huawei") || body.contains("dg8045") || body.contains("hg630")) hint = "Huawei / WE (use embedded browser)";
                    else if (body.contains("tp-link") || body.contains("archer")) hint = "TP-Link (use embedded browser)";
                    else if (body.contains("tenda")) hint = "Tenda (use embedded browser)";
                    RouterModels.RouterResult res = RouterModels.RouterResult.ok("Detected " + hint + " at " + url);
                    res.driverId = "universal_web";
                    res.modelHint = hint;
                    return res;
                }
            } catch (Exception ignored) {}
        }
        RouterModels.RouterResult fail = RouterModels.RouterResult.fail("Could not fingerprint router at " + gw);
        fail.driverId = "universal_web";
        return fail;
    }
}
