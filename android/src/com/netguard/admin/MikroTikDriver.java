package com.netguard.admin;

import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Direct driver for MikroTik RouterOS v7 REST API (supports devices, Block/Unblock,
 * per-device Simple Queue speed limits, and reboot).
 */
public class MikroTikDriver implements RouterDriver {
    @Override public String getId() { return "mikrotik"; }
    @Override public String getDisplayName() { return "MikroTik RouterOS v7"; }
    @Override public boolean supportsDirectDevices() { return true; }
    @Override public boolean supportsBlock() { return true; }
    @Override public boolean supportsSpeedLimit() { return true; }
    @Override public boolean supportsReboot() { return true; }

    private Map<String, String> authHeaders(RouterModels.RouterCredentials creds) {
        Map<String, String> h = new HashMap<>();
        String tok = Base64.encodeToString((creds.username + ":" + creds.password).getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
        h.put("Authorization", "Basic " + tok);
        return h;
    }

    private String cleanBase(RouterModels.RouterCredentials creds) {
        String b = (creds.baseUrl == null || creds.baseUrl.isEmpty()) ? "https://192.168.88.1" : creds.baseUrl;
        return b.replaceAll("/+$", "");
    }

    @Override
    public RouterModels.RouterResult testAndSync(RouterModels.RouterCredentials creds) {
        try {
            LanHttpClient http = new LanHttpClient(creds.trustLocalCert);
            String base = cleanBase(creds);
            Map<String, String> h = authHeaders(creds);
            LanHttpClient.Response r = http.get(base + "/rest/ip/dhcp-server/lease", h, 5000);
            if (r.code != 200) return RouterModels.RouterResult.fail("MikroTik HTTP " + r.code);

            // Load blocked firewall rules
            Map<String, String> blockedMacs = new HashMap<>();
            LanHttpClient.Response fb = http.get(base + "/rest/ip/firewall/filter", h, 5000);
            if (fb.code == 200 && fb.body.trim().startsWith("[")) {
                JSONArray rules = new JSONArray(fb.body);
                for (int i = 0; i < rules.length(); i++) {
                    JSONObject ru = rules.getJSONObject(i);
                    String cm = ru.optString("comment", "");
                    if (cm.startsWith("netguard-block-")) {
                        blockedMacs.put(ru.optString("src-mac-address", "").toUpperCase(Locale.US), ru.optString(".id", ""));
                    }
                }
            }

            JSONArray arr = new JSONArray(r.body);
            RouterModels.RouterResult res = RouterModels.RouterResult.ok("Connected to MikroTik (" + arr.length() + " leases)");
            res.driverId = getId();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                String mac = o.optString("mac-address", "").toUpperCase(Locale.US);
                if (mac.isEmpty()) continue;
                RouterModels.RouterDevice d = new RouterModels.RouterDevice();
                d.mac = mac;
                d.ip = o.optString("address", "");
                d.name = o.optString("host-name", d.ip);
                d.band = "DHCP";
                d.active = "bound".equalsIgnoreCase(o.optString("status", ""));
                d.blocked = blockedMacs.containsKey(mac);
                d.ruleId = blockedMacs.getOrDefault(mac, "");
                res.devices.add(d);
            }
            return res;
        } catch (Exception e) {
            return RouterModels.RouterResult.fail("MikroTik error: " + e.getMessage());
        }
    }

    @Override
    public RouterModels.RouterResult setBlocked(RouterModels.RouterCredentials creds, String mac, String ip, String name, boolean blocked) {
        try {
            LanHttpClient http = new LanHttpClient(creds.trustLocalCert);
            String base = cleanBase(creds);
            Map<String, String> h = authHeaders(creds);
            String normMac = mac.toUpperCase(Locale.US);
            String comment = "netguard-block-" + normMac;
            LanHttpClient.Response ex = http.get(base + "/rest/ip/firewall/filter?comment=" + comment, h, 5000);
            JSONArray rules = ex.body.trim().startsWith("[") ? new JSONArray(ex.body) : new JSONArray();
            if (blocked && rules.length() == 0) {
                JSONObject payload = new JSONObject();
                payload.put("chain", "forward");
                payload.put("src-mac-address", normMac);
                payload.put("action", "drop");
                payload.put("comment", comment);
                LanHttpClient.Response r = http.postJson(base + "/rest/ip/firewall/filter/add", payload.toString(), h, 5000);
                return r.code >= 200 && r.code < 300 ? RouterModels.RouterResult.ok("Blocked on MikroTik.") : RouterModels.RouterResult.fail("HTTP " + r.code);
            } else if (!blocked) {
                for (int i = 0; i < rules.length(); i++) {
                    String id = rules.getJSONObject(i).optString(".id", "");
                    if (!id.isEmpty()) http.request("DELETE", base + "/rest/ip/firewall/filter/" + id, null, h, 5000);
                }
                return RouterModels.RouterResult.ok("Unblocked on MikroTik.");
            }
            return RouterModels.RouterResult.ok("Already blocked.");
        } catch (Exception e) {
            return RouterModels.RouterResult.fail("MikroTik block failed: " + e.getMessage());
        }
    }

    @Override
    public RouterModels.RouterResult setSpeedLimit(RouterModels.RouterCredentials creds, String mac, String ip, double downMbps, double upMbps) {
        try {
            LanHttpClient http = new LanHttpClient(creds.trustLocalCert);
            String base = cleanBase(creds);
            Map<String, String> h = authHeaders(creds);
            String qname = "netguard-" + mac.toUpperCase(Locale.US).replace(":", "");
            LanHttpClient.Response ex = http.get(base + "/rest/queue/simple?name=" + qname, h, 5000);
            JSONArray queues = ex.body.trim().startsWith("[") ? new JSONArray(ex.body) : new JSONArray();
            if (downMbps <= 0 && upMbps <= 0) {
                for (int i = 0; i < queues.length(); i++) {
                    http.request("DELETE", base + "/rest/queue/simple/" + queues.getJSONObject(i).optString(".id", ""), null, h, 5000);
                }
                return RouterModels.RouterResult.ok("Speed limit removed.");
            }
            String maxLimit = Math.max(64, (int) Math.round(upMbps * 1000)) + "k/" + Math.max(64, (int) Math.round(downMbps * 1000)) + "k";
            JSONObject payload = new JSONObject();
            payload.put("name", qname);
            payload.put("target", ip + "/32");
            payload.put("max-limit", maxLimit);
            LanHttpClient.Response r = queues.length() > 0
                ? http.request("PATCH", base + "/rest/queue/simple/" + queues.getJSONObject(0).optString(".id", ""), payload.toString(), h, 5000)
                : http.postJson(base + "/rest/queue/simple/add", payload.toString(), h, 5000);
            return r.code >= 200 && r.code < 300 ? RouterModels.RouterResult.ok("Speed limit set: " + maxLimit) : RouterModels.RouterResult.fail("HTTP " + r.code);
        } catch (Exception e) {
            return RouterModels.RouterResult.fail("MikroTik limit failed: " + e.getMessage());
        }
    }

    @Override
    public RouterModels.RouterResult reboot(RouterModels.RouterCredentials creds) {
        try {
            LanHttpClient http = new LanHttpClient(creds.trustLocalCert);
            LanHttpClient.Response r = http.postJson(cleanBase(creds) + "/rest/system/reboot", "{}", authHeaders(creds), 5000);
            return r.code >= 200 && r.code < 300 ? RouterModels.RouterResult.ok("MikroTik reboot sent.") : RouterModels.RouterResult.fail("HTTP " + r.code);
        } catch (Exception e) {
            return RouterModels.RouterResult.fail("Reboot failed: " + e.getMessage());
        }
    }
}
