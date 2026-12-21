package com.matthewuhlar.iotsentinel.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.matthewuhlar.iotsentinel.config.AiAgentProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Cached, rate-limited NVD CVE lookup tool for the AI investigation agent.
 * Queries the public NVD 2.0 API when app.ai.nvd-live-enabled=true and falls
 * back cleanly to an offline reference catalog of well-known embedded IoT CVEs
 * for deterministic Demo Mode and offline CI evaluation suites.
 */
@Service
public class NvdCveClient {

    private static final Logger log = LoggerFactory.getLogger(NvdCveClient.class);
    private static final String NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    private static final long MIN_LIVE_INTERVAL_MS = 1200L;

    private final AiAgentProperties properties;
    private final ObjectMapper objectMapper;
    private final RestClient restClient;
    private final Map<String, CacheEntry> cache = new ConcurrentHashMap<>();
    private final Object rateLock = new Object();
    private long lastLiveCallMs = 0L;

    public NvdCveClient(AiAgentProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(4));
        factory.setReadTimeout(Duration.ofSeconds(8));
        this.restClient = RestClient.builder()
                .requestFactory(factory)
                .defaultHeader("User-Agent", "IoT-Sentinel-ReadOnly/0.1")
                .build();
    }

    public LookupResponse lookup(String vendor, String product, String version) {
        String cleanVendor = sanitizeToken(vendor);
        String cleanProduct = sanitizeToken(product);
        String cleanVersion = sanitizeToken(version);

        if (cleanProduct.isEmpty() && cleanVendor.isEmpty()) {
            return new LookupResponse(List.of(), false, "empty_query");
        }

        String cacheKey = (cleanVendor + "|" + cleanProduct + "|" + cleanVersion).toLowerCase(Locale.ROOT);
        CacheEntry existing = cache.get(cacheKey);
        if (existing != null && existing.expiresAt().isAfter(Instant.now())) {
            return new LookupResponse(existing.records(), true, existing.source());
        }

        List<CveRecord> records = List.of();
        String source = "offline_catalog";

        if (properties.isNvdLiveEnabled()) {
            List<CveRecord> live = fetchFromNvdApi(cleanVendor, cleanProduct, cleanVersion);
            if (!live.isEmpty()) {
                records = live;
                source = "nvd_api_v2";
            }
        }

        if (records.isEmpty()) {
            records = lookupOfflineCatalog(cleanVendor, cleanProduct, cleanVersion);
        }

        Instant expiresAt = Instant.now().plus(Duration.ofMinutes(Math.max(5, properties.getNvdCacheMinutes())));
        cache.put(cacheKey, new CacheEntry(records, expiresAt, source));
        return new LookupResponse(records, false, source);
    }

    public int cacheSize() {
        return cache.size();
    }

    private List<CveRecord> fetchFromNvdApi(String vendor, String product, String version) {
        synchronized (rateLock) {
            long now = System.currentTimeMillis();
            long waitMs = MIN_LIVE_INTERVAL_MS - (now - lastLiveCallMs);
            if (waitMs > 0) {
                try {
                    Thread.sleep(waitMs);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    return List.of();
                }
            }
            lastLiveCallMs = System.currentTimeMillis();
        }

        String keyword = String.join(" ", List.of(vendor, product, version).stream()
                .filter(s -> !s.isBlank())
                .toList());
        String encoded = URLEncoder.encode(keyword, StandardCharsets.UTF_8);
        String url = NVD_BASE_URL + "?keywordSearch=" + encoded + "&resultsPerPage=5";

        try {
            RestClient.RequestHeadersSpec<?> req = restClient.get().uri(url);
            if (properties.getNvdApiKey() != null && !properties.getNvdApiKey().isBlank()) {
                req = req.header("apiKey", properties.getNvdApiKey().trim());
            }
            String body = req.retrieve().body(String.class);
            if (body == null || body.isBlank()) {
                return List.of();
            }
            return parseNvdJson(body);
        } catch (Exception ex) {
            log.warn("Live NVD lookup failed for '{}': {}", keyword, ex.getMessage());
            return List.of();
        }
    }

    List<CveRecord> parseNvdJson(String body) {
        try {
            JsonNode root = objectMapper.readTree(body);
            JsonNode vulns = root.path("vulnerabilities");
            if (!vulns.isArray()) {
                return List.of();
            }
            List<CveRecord> results = new ArrayList<>();
            for (JsonNode wrapper : vulns) {
                JsonNode cve = wrapper.path("cve");
                String id = cve.path("id").asText("");
                if (id.isBlank()) continue;

                String summary = "";
                for (JsonNode desc : cve.path("descriptions")) {
                    if ("en".equalsIgnoreCase(desc.path("lang").asText())) {
                        summary = desc.path("value").asText("");
                        break;
                    }
                }
                double cvss = extractCvssScore(cve.path("metrics"));
                String severity = cvssToSeverity(cvss);
                results.add(new CveRecord(id, severity, cvss, truncate(summary, 280)));
            }
            return results;
        } catch (Exception ex) {
            return List.of();
        }
    }

    private List<CveRecord> lookupOfflineCatalog(String vendor, String product, String version) {
        String combined = (vendor + " " + product + " " + version).toLowerCase(Locale.ROOT);
        List<CveRecord> matches = new ArrayList<>();

        if (combined.contains("boa")) {
            matches.add(new CveRecord(
                    "CVE-2017-9833",
                    "HIGH",
                    7.5,
                    "Boa 0.94.14rc21 embedded web server allows arbitrary file access via crafted CGI requests and has been unmaintained since 2005."
            ));
            matches.add(new CveRecord(
                    "CVE-2021-33558",
                    "HIGH",
                    7.5,
                    "Discontinued Boa web server deployments on IP cameras frequently expose unpatched authentication bypass and path traversal flaws."
            ));
        }
        if (combined.contains("rompager")) {
            matches.add(new CveRecord(
                    "CVE-2014-9222",
                    "CRITICAL",
                    9.8,
                    "Allegro RomPager 4.07 'Misfortune Cookie' vulnerability allows remote memory corruption and full administrative takeover via a crafted HTTP cookie."
            ));
        }
        if (combined.contains("goahead")) {
            matches.add(new CveRecord(
                    "CVE-2017-17562",
                    "HIGH",
                    8.1,
                    "Embedthis GoAhead embedded web server versions prior to 3.6.5 allow remote code execution when CGI is enabled with untrusted environment variables."
            ));
        }
        if (combined.contains("miniupnp")) {
            matches.add(new CveRecord(
                    "CVE-2019-12107",
                    "HIGH",
                    7.5,
                    "MiniUPnPd up to 2.1 allows information disclosure and improper UPnP subscription handling on exposed gateway interfaces."
            ));
        }
        if (combined.contains("busybox") && (combined.contains("1.20") || combined.contains("1.21") || combined.contains("1.24"))) {
            matches.add(new CveRecord(
                    "CVE-2016-2148",
                    "CRITICAL",
                    9.8,
                    "BusyBox prior to 1.25.0 contains a heap-based buffer overflow in udhcpc DHCP option parsing, indicating severely outdated IoT firmware."
            ));
        }
        if (combined.contains("lighttpd") && (combined.contains("1.4.55") || combined.contains("1.4.59"))) {
            matches.add(new CveRecord(
                    "CVE-2022-22707",
                    "MEDIUM",
                    5.3,
                    "lighttpd before 1.4.64 has a known denial-of-service / request-handling defect; verify router firmware is current."
            ));
        }
        return matches;
    }

    private static double extractCvssScore(JsonNode metrics) {
        JsonNode v31 = metrics.path("cvssMetricV31");
        if (v31.isArray() && !v31.isEmpty()) {
            return v31.get(0).path("cvssData").path("baseScore").asDouble(0.0);
        }
        JsonNode v30 = metrics.path("cvssMetricV30");
        if (v30.isArray() && !v30.isEmpty()) {
            return v30.get(0).path("cvssData").path("baseScore").asDouble(0.0);
        }
        JsonNode v2 = metrics.path("cvssMetricV2");
        if (v2.isArray() && !v2.isEmpty()) {
            return v2.get(0).path("cvssData").path("baseScore").asDouble(0.0);
        }
        return 0.0;
    }

    private static String cvssToSeverity(double score) {
        if (score >= 9.0) return "CRITICAL";
        if (score >= 7.0) return "HIGH";
        if (score >= 4.0) return "MEDIUM";
        return "LOW";
    }

    private static String sanitizeToken(String raw) {
        if (raw == null) return "";
        return raw.replaceAll("[^A-Za-z0-9._\\-/ ]", " ").trim().replaceAll("\\s+", " ");
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }

    private record CacheEntry(List<CveRecord> records, Instant expiresAt, String source) {}

    public record CveRecord(String cveId, String severity, double cvssScore, String summary) {}

    public record LookupResponse(List<CveRecord> cves, boolean fromCache, String source) {}
}
