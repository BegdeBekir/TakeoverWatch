package io.github.begdebekir.burp.takeoverwatch;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Broken link hijacking: pages and scripts that load resources from takeover-prone third-party services (S3 / GCS buckets,
 * Azure Blob, GitHub Pages, Heroku…). When the referenced bucket or app no longer exists, anyone can register it and serve
 * content that the victim page loads — a script reference becomes stored XSS on every visitor.
 */
public final class References {
    private References() {}

    /**
     * @param url        the referenced URL as found (scheme added when protocol-relative)
     * @param resource   the claimable resource: host, or host/bucket for path-style bucket URLs
     * @param probeUrl   the URL to request to see whether the resource exists
     * @param executable true when the page executes or embeds it (script, iframe, stylesheet, object)
     */
    public record Ref(String url, String host, String resource, String probeUrl, Fingerprints.Service service, boolean executable) {}

    static final Pattern URL = Pattern.compile("(?i)(https?:)?//([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::[0-9]+)?(/[^\\s\"'<>`)\\\\]*)?");
    static final Pattern PATH_STYLE = Pattern.compile("^(?:s3(?:[.-][a-z0-9-]+)?\\.amazonaws\\.com|storage\\.googleapis\\.com|storage\\.cloud\\.google\\.com)$");
    static final Pattern EXEC_TAG = Pattern.compile("(?i)<(script|iframe|link|embed|object|frame)\\b[^>]*$");
    static final Pattern EXEC_JS = Pattern.compile("(?i)(?:\\.src\\s*=|import\\s*\\(?|loadScript|getScript|importScripts|createElement\\(\\s*['\"]script)[^;]{0,80}$");
    static final int MAX_REFS = 200;

    /** Third-party references to takeover-prone services in a response body; the page's own host is skipped. */
    public static List<Ref> find(String body, String pageHost) {
        Map<String, Ref> out = new LinkedHashMap<>();
        if (body == null) return new ArrayList<>();
        String own = pageHost == null ? "" : pageHost.toLowerCase(Locale.ROOT);
        Matcher m = URL.matcher(body);
        while (m.find() && out.size() < MAX_REFS) {
            String host = m.group(2).toLowerCase(Locale.ROOT);
            if (host.equals(own)) continue;
            Fingerprints.Service s = Fingerprints.byCname(host);
            if (s == null) continue;
            String path = m.group(3) == null ? "/" : m.group(3);
            String resource = host;
            String probe = "https://" + host + "/";
            if (PATH_STYLE.matcher(host).matches()) {
                String[] seg = path.split("[/?#]");
                if (seg.length < 2 || seg[1].isEmpty()) continue; // the service itself, not a bucket
                resource = host + "/" + seg[1];
                probe = "https://" + host + "/" + seg[1] + "/";
            }
            String before = body.substring(Math.max(0, m.start() - 300), m.start());
            boolean exec = EXEC_TAG.matcher(before).find() || EXEC_JS.matcher(before).find()
                    || path.toLowerCase(Locale.ROOT).matches(".*\\.(?:js|mjs)(?:[?#].*)?$");
            String url = (m.group(1) == null ? "https:" : "") + m.group();
            Ref prev = out.get(resource);
            if (prev == null || (exec && !prev.executable())) out.put(resource, new Ref(url, host, resource, probe, s, exec));
        }
        return new ArrayList<>(out.values());
    }
}
