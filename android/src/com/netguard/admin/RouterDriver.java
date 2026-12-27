package com.netguard.admin;

public interface RouterDriver {
    String getId();
    String getDisplayName();
    boolean supportsDirectDevices();
    boolean supportsBlock();
    boolean supportsSpeedLimit();
    boolean supportsReboot();

    RouterModels.RouterResult testAndSync(RouterModels.RouterCredentials creds);
    RouterModels.RouterResult setBlocked(RouterModels.RouterCredentials creds, String mac, String ip, String name, boolean blocked);
    RouterModels.RouterResult setSpeedLimit(RouterModels.RouterCredentials creds, String mac, String ip, double downMbps, double upMbps);
    RouterModels.RouterResult reboot(RouterModels.RouterCredentials creds);

    default RouterModels.RouterResult diagnose(RouterModels.RouterCredentials creds) {
        return RouterModels.RouterResult.fail("Diagnostics not implemented for " + getDisplayName());
    }
}
