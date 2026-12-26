package com.netguard.admin;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Iterator;
import java.util.Locale;

/**
 * Direct driver for OpenWrt routers via ubus JSON-RPC API.
 */
public class OpenWrtDriver implements RouterDriver {
    @Override public String getId() { return "openwrt"; }
    @Override public String getDisplayName() { return "OpenWrt (ubus API)"; }
    @Override public boolean supportsDirectDevices() { return true; }
    @Override public boolean supportsBlock() { return false; }
    @Override public boolean supportsSpeedLimit() { return false; }
    @Override public boolean supportsReboot() { return true; }

    private String ubusCall(LanHttpClient http, String base, String sid, String obj, String method, JSONObject params) throws Exception {
        JSONObject req = new JSONObject();
        req.put("jsonrpc", "2.0");
        req.put("id", 1);
        req.put("method", "call");
        JSONArray p = new JSONArray();
        p.put(sid);
        p.put(obj);
        p.put(method);
        p.put(params);
        req.put("params", p);
        LanHttpClient.Response r = http.postJson(base + "/ubus", req.toString(), null, 5000);
        if (r.code != 200) throw new Exception("HTTP " + r.code);
        return r.body;
    }

    private String login(LanHttpClient http, String base, RouterModels.RouterCredentials creds) throws Exception {
        JSONObject params = new JSONObject();
        params.put("username", creds.username.isEmpty() ? "root" : creds.username);
        params.put("password", creds.password);
        JSONObject res = new JSONObject(ubusCall(http, base, "00000000000000000000000000000000", "session", "login", params));
        JSONArray result = res.optJSONArray("result");
        if (result != null && result.length() >= 2 && result.optInt(0, -1) == 0) {
            return result.getJSONObject(1).optString("ubus_rpc_session", "");
        }
        throw new Exception("Invalid OpenWrt credentials.");
    }

    @Override
    public RouterModels.RouterResult testAndSync(RouterModels.RouterCredentials creds) {
        try {
            LanHttpClient http = new LanHttpClient(creds.trustLocalCert);
            String base = (creds.baseUrl == null || creds.baseUrl.isEmpty()) ? "http://192.168.1.1" : creds.baseUrl.replaceAll("/+$", "");
            String sid = login(http, base, creds);
            JSONObject hintsRes = new JSONObject(ubusCall(http, base, sid, "luci-rpc", "getHostHints", new JSONObject()));
            JSONArray rArr = hintsRes.optJSONArray("result");
            RouterModels.RouterResult out = RouterModels.RouterResult.ok("Connected to OpenWrt");
            out.driverId = getId();
            if (rArr != null && rArr.length() >= 2) {
                JSONObject hosts = rArr.getJSONObject(1);
                Iterator<String> keys = hosts.keys();
                while (keys.hasNext()) {
                    String mac = keys.next();
                    JSONObject h = hosts.optJSONObject(mac);
                    if (h == null) continue;
                    JSONArray ips = h.optJSONArray("ipaddrs");
                    RouterModels.RouterDevice d = new RouterModels.RouterDevice();
                    d.mac = mac.toUpperCase(Locale.US);
                    d.ip = (ips != null && ips.length() > 0) ? ips.optString(0, "") : "";
                    d.name = h.optString("name", d.ip);
                    d.band = "OpenWrt";
                    d.active = true;
                    out.devices.add(d);
                }
            }
            return out;
        } catch (Exception e) {
            return RouterModels.RouterResult.fail("OpenWrt error: " + e.getMessage());
        }
    }

    @Override
    public RouterModels.RouterResult setBlocked(RouterModels.RouterCredentials creds, String mac, String ip, String name, boolean blocked) {
        return RouterModels.RouterResult.fail("Install UCI firewall RPC script on OpenWrt or use Router Admin browser.");
    }

    @Override
    public RouterModels.RouterResult setSpeedLimit(RouterModels.RouterCredentials creds, String mac, String ip, double downMbps, double upMbps) {
        return RouterModels.RouterResult.fail("Configure SQM/tc on OpenWrt or use Router Admin browser.");
    }

    @Override
    public RouterModels.RouterResult reboot(RouterModels.RouterCredentials creds) {
        try {
            LanHttpClient http = new LanHttpClient(creds.trustLocalCert);
            String base = creds.baseUrl.replaceAll("/+$", "");
            String sid = login(http, base, creds);
            ubusCall(http, base, sid, "system", "reboot", new JSONObject());
            return RouterModels.RouterResult.ok("OpenWrt reboot sent.");
        } catch (Exception e) {
            return RouterModels.RouterResult.fail("OpenWrt reboot failed: " + e.getMessage());
        }
    }
}
