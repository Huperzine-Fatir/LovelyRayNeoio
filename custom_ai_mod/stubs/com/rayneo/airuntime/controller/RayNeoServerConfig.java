package com.rayneo.airuntime.controller;

import java.util.LinkedHashMap;
import java.util.Map;

public final class RayNeoServerConfig {
    public RayNeoServerConfig() {}

    public final Map<String, String> getHeaders() {
        return new LinkedHashMap<>();
    }

    public final String getCustomUrl() {
        return "";
    }

    public final String getCustomAppId() {
        return "";
    }

    public final String getCustomAppKey() {
        return "";
    }

    public final String getCustomReportUrl() {
        return "";
    }
}
