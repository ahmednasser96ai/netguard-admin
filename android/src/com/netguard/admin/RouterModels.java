package com.netguard.admin;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

public class RouterModels {
    public static class RouterCredentials {
        public String driverId = "universal_web";
        public String baseUrl = "https://192.168.1.1";
        public String username = "admin";
        public String password = "";
        public boolean trustLocalCert = true;
        public String gatewayKey = "192.168.1.1";
    }

    public static class RouterDevice {
        public String name = "";
        public String ip = "";
        public String mac = "";
        public String band = "Wi-Fi";
        public boolean blocked = false;
        public boolean active = true;
        public String ruleId = "";
        public int latencyMs = 0;

        public JSONObject toJson() {
            JSONObject o = new JSONObject();
            try {
                o.put("name", name);
                o.put("ip", ip);
                o.put("mac", mac);
                o.put("band", band);
                o.put("blocked", blocked);
                o.put("active", active);
                o.put("ruleId", ruleId);
                o.put("latencyMs", latencyMs);
                o.put("source", "router_api");
            } catch (Exception ignored) {}
            return o;
        }
    }

    public static class RouterResult {
        public boolean ok;
        public String message;
        public List<RouterDevice> devices = new ArrayList<>();
        public String driverId = "";
        public String modelHint = "";

        public static RouterResult ok(String msg) {
            RouterResult r = new RouterResult();
            r.ok = true;
            r.message = msg == null ? "OK" : msg;
            return r;
        }

        public static RouterResult fail(String msg) {
            RouterResult r = new RouterResult();
            r.ok = false;
            r.message = msg == null ? "Failed" : msg;
            return r;
        }

        public JSONObject toJson() {
            JSONObject o = new JSONObject();
            try {
                o.put("ok", ok);
                o.put("message", message == null ? "" : message);
                o.put("driverId", driverId == null ? "" : driverId);
                o.put("modelHint", modelHint == null ? "" : modelHint);
                JSONArray arr = new JSONArray();
                for (RouterDevice d : devices) arr.put(d.toJson());
                o.put("devices", arr);
            } catch (Exception ignored) {}
            return o;
        }
    }
}
