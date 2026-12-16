package io.github.begdebekir.burp.takeoverwatch;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/** TakeoverWatch — subdomain takeover detection (CNAME chains, dangling records, unclaimed-service fingerprints). */
public class TakeoverWatchExtension implements BurpExtension {
    static final String NAME = "TakeoverWatch";
    static final String BG = "A subdomain takeover happens when a DNS record (usually a CNAME) points to a third-party service resource that no longer exists. "
            + "Anyone can claim that resource on the provider and serve content on the victim's subdomain: phishing, cookie theft, CSP/CORS bypass.";
    static final String FIX = "Remove DNS records that point to deprovisioned resources, or re-claim the resource. Delete DNS records before deleting cloud resources.";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private ResultsTable refs;
    private JCheckBox auto;
    private JCheckBox checkRefs;
    private final Set<String> checkedRefs = ConcurrentHashMap.newKeySet();
    private final AtomicInteger nr = new AtomicInteger();
    private JCheckBox scopeOnly;
    private JTextField dnsServer;
    private JCheckBox publicFallback;
    private JTextArea hostList;
    private final Set<String> checked = ConcurrentHashMap.newKeySet();
    private final java.util.concurrent.atomic.AtomicBoolean warnedHijack = new java.util.concurrent.atomic.AtomicBoolean();
    private final AtomicInteger n = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "takeover", 4);
        api.scanner().registerPassiveScanCheck(new Passive(), ScanCheckType.PER_HOST);
        api.http().registerHttpHandler(new Watcher());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.logging().logToOutput(NAME + " loaded — " + Fingerprints.SERVICES.size() + " service fingerprints.");
    }

    private JComponent buildUi() {
        auto = new JCheckBox("Check every new host seen in Proxy", Ui.prefBool(api, "tw.auto", true));
        auto.addActionListener(e -> Ui.savePrefBool(api, "tw.auto", auto.isSelected()));
        scopeOnly = new JCheckBox("In-scope only", Ui.prefBool(api, "tw.scope", true));
        scopeOnly.addActionListener(e -> Ui.savePrefBool(api, "tw.scope", scopeOnly.isSelected()));
        dnsServer = new JTextField(Ui.pref(api, "tw.dns", ""), 12);
        dnsServer.setToolTipText("Empty = system resolver; or e.g. 1.1.1.1");
        publicFallback = new JCheckBox("Use public resolvers (" + Dns.PUBLIC + ") if the system resolver hijacks NXDOMAIN", Ui.prefBool(api, "tw.publicdns", false));
        publicFallback.setToolTipText("Off by default. When on and the system resolver answers non-existent names, DNS lookups are sent to public resolvers instead.");
        Dns.setPublicFallback(publicFallback.isSelected());
        publicFallback.addActionListener(e -> {
            Ui.savePrefBool(api, "tw.publicdns", publicFallback.isSelected());
            Dns.setPublicFallback(publicFallback.isSelected());
        });
        hostList = Ui.area(5, "", Ui.mono(api));
        JButton check = Ui.button("Check these hosts", e -> {
            Ui.savePref(api, "tw.dns", dnsServer.getText());
            for (String h : Text.lines(hostList.getText())) {
                String host = h.replaceAll("^https?://", "").replaceAll("[/:].*$", "").toLowerCase();
                if (!host.isEmpty()) Workers.run(api, pool, () -> check(host, null, true));
            }
        });
        table = new ResultsTable(api, new String[]{"#", "Host", "CNAME chain", "Service", "Target NXDOMAIN", "Unclaimed page", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setColumnWidths(40, 240, 360, 140, 110, 140, 100);
        checkRefs = new JCheckBox("Check third-party buckets / pages referenced by proxied pages (one request per resource)", Ui.prefBool(api, "tw.refs", true));
        checkRefs.setToolTipText("Finds S3 / GCS / Azure Blob buckets, GitHub Pages, Heroku… resources that in-scope pages load or link to, and checks whether they still exist (broken link hijacking).");
        checkRefs.addActionListener(e -> Ui.savePrefBool(api, "tw.refs", checkRefs.isSelected()));
        refs = new ResultsTable(api, new String[]{"#", "Referenced resource", "Service", "Loaded as", "Found on", "Evidence", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
        refs.persistIn("refs");
        refs.setColumnWidths(40, 320, 140, 110, 300, 200, 100);
        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("TakeoverWatch — subdomain takeover detector",
                "Follows each host's CNAME chain, flags records that point to " + Fingerprints.SERVICES.size()
                        + " takeover-prone services, detects dangling (NXDOMAIN) targets and \"unclaimed resource\" pages. Paste a subdomain list below to bulk-check."), BorderLayout.NORTH);
        top.add(Ui.stack(Ui.row(auto, scopeOnly, new JLabel("DNS server:"), dnsServer), Ui.row(publicFallback), Ui.row(checkRefs),
                Ui.titled("Hosts to check (one per line)", Ui.scroll(hostList)), Ui.row(check)), BorderLayout.SOUTH);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        JTabbedPane results = new JTabbedPane();
        results.addTab("Subdomains", table);
        results.addTab("Hijackable references", refs);
        root.add(results, BorderLayout.CENTER);
        return root;
    }

    /**
     * Full check of one host. When no response is supplied (manual check), GET / is fetched over https then http.
     */
    void check(String host, HttpRequestResponse response, boolean force) {
        if (!force && !checked.add(host)) return;
        checked.add(host);
        Dns.Result dns = Dns.resolve(host, dnsServer == null ? "" : dnsServer.getText());
        Fingerprints.Service cnameService = null;
        for (String c : dns.cnameChain()) {
            cnameService = Fingerprints.byCname(c);
            if (cnameService != null) break;
        }
        String server = dnsServer == null ? "" : dnsServer.getText();
        boolean hostResolves = Dns.resolves(host, server);
        if (Dns.systemResolverHijacks() && warnedHijack.compareAndSet(false, true))
            api.logging().logToOutput("TakeoverWatch: the system DNS resolver answers non-existent names (NXDOMAIN hijacking); "
                    + (Dns.publicFallback ? "using public resolvers " + Dns.PUBLIC + " instead."
                       : "dangling records may be missed. Set a DNS server or enable the public-resolver option in the TakeoverWatch tab."));
        HttpRequestResponse rr = response;
        if (rr == null && hostResolves) {
            rr = Net.send(api, HttpRequest.httpRequestFromUrl("https://" + host + "/"));
            if (rr == null) rr = Net.send(api, HttpRequest.httpRequestFromUrl("http://" + host + "/"));
        }
        Fingerprints.Service bodyService = rr == null ? null : Fingerprints.byBody(rr.response().bodyToString(), cnameService);
        boolean hostNx = !hostResolves;
        boolean danglingUnknown = cnameService == null && !dns.cnameChain().isEmpty() && dns.finalTargetNxdomain();
        Fingerprints.Verdict v = Fingerprints.verdict(cnameService, dns.finalTargetNxdomain(), bodyService);
        if (v == Fingerprints.Verdict.NONE && danglingUnknown) v = Fingerprints.Verdict.POTENTIAL;
        boolean show = v != Fingerprints.Verdict.NONE || force;
        if (show && table != null) {
            Color c = switch (v) {
                case VULNERABLE -> ResultsTable.RED;
                case LIKELY -> ResultsTable.ORANGE;
                case POTENTIAL -> ResultsTable.YELLOW;
                default -> null;
            };
            String chain = dns.error() != null ? "DNS error: " + dns.error() : dns.cnameChain().isEmpty() ? (hostNx ? "(host does not resolve)" : "(no CNAME)") : String.join(" → ", dns.cnameChain());
            table.add(new Object[]{n.incrementAndGet(), host, chain, cnameService != null ? cnameService.name() : danglingUnknown ? "unknown (dangling)" : "-",
                    dns.cnameChain().isEmpty() ? "-" : dns.finalTargetNxdomain() ? "YES" : "no",
                    bodyService == null ? "-" : bodyService.name(), v.name()}, c, "Response", rr);
        }
        if (v != Fingerprints.Verdict.NONE) report(rr, host, dns, cnameService, bodyService, v);
    }

    private void report(HttpRequestResponse rr, String host, Dns.Result dns, Fingerprints.Service cnameService,
                        Fingerprints.Service bodyService, Fingerprints.Verdict v) {
        try {
            api.siteMap().add(issue(rr, host, dns, cnameService, bodyService, v));
        } catch (Exception ignored) {
            // Community edition
        }
    }

    static AuditIssue issue(HttpRequestResponse rr, String host, Dns.Result dns, Fingerprints.Service cnameService,
                            Fingerprints.Service bodyService, Fingerprints.Verdict v) {
        List<String> facts = new ArrayList<>();
        if (!dns.cnameChain().isEmpty()) facts.add("CNAME chain: " + Issues.code(host + " → " + String.join(" → ", dns.cnameChain())));
        if (cnameService != null) facts.add("The CNAME points to <b>" + Text.html(cnameService.name()) + "</b>, a service known to allow takeovers.");
        if (dns.finalTargetNxdomain()) facts.add("The final CNAME target <b>does not resolve (NXDOMAIN)</b>: the resource was deleted but the record remains.");
        if (bodyService != null) facts.add("The page shows the <b>" + Text.html(bodyService.name()) + "</b> \"unclaimed resource\" message.");
        String claim = cnameService != null ? cnameService.name() : bodyService != null ? bodyService.name() : "the provider";
        AuditIssueSeverity sev = v == Fingerprints.Verdict.VULNERABLE ? AuditIssueSeverity.HIGH
                : v == Fingerprints.Verdict.LIKELY ? AuditIssueSeverity.MEDIUM : AuditIssueSeverity.INFORMATION;
        AuditIssueConfidence conf = v == Fingerprints.Verdict.VULNERABLE ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE;
        String name = "Subdomain takeover " + (v == Fingerprints.Verdict.VULNERABLE ? "" : "candidate ") + "(" + claim + ")";
        String detail = Issues.ul(facts) + "To confirm, try to register the same resource name on " + Text.html(claim)
                + " (bucket, app, page…) — only with authorisation, and release it afterwards.";
        if (rr == null) return Issues.issue(name, detail, FIX, BG, "https://" + host + "/", sev, conf);
        return Issues.issue(name, detail, FIX, BG, rr, sev, conf, bodyService != null && bodyService.body() != null ? markBody(rr, bodyService) : rr);
    }

    static HttpRequestResponse markBody(HttpRequestResponse rr, Fingerprints.Service s) {
        var m = s.body().matcher(rr.response().bodyToString());
        return m.find() ? Issues.markResponse(rr, m.group()) : rr;
    }

    // -------------------------------------------------------------- broken link hijacking

    /** Checks every takeover-prone third-party resource a page references; returns the number of hijackable ones. */
    int checkReferences(HttpRequestResponse page) {
        if (!Net.ok(page)) return 0;
        String body = page.response().bodyToString();
        if (body.length() > 3_000_000) return 0;
        int found = 0;
        for (References.Ref ref : References.find(body, page.request().httpService().host())) {
            if (!checkedRefs.add(ref.resource())) continue;
            if (checkReference(ref, page)) found++;
        }
        return found;
    }

    boolean checkReference(References.Ref ref, HttpRequestResponse page) {
        String server = dnsServer == null ? "" : dnsServer.getText();
        boolean resolves = Dns.resolves(ref.host(), server);
        HttpRequestResponse probe = null;
        Fingerprints.Service unclaimed = null;
        Fingerprints.Verdict v = Fingerprints.Verdict.NONE;
        String evidence;
        if (!resolves) {
            v = ref.service().nxdomain() ? Fingerprints.Verdict.VULNERABLE : Fingerprints.Verdict.LIKELY;
            evidence = "host does not resolve (NXDOMAIN)";
        } else {
            probe = Net.send(api, HttpRequest.httpRequestFromUrl(ref.probeUrl()));
            if (probe != null && probe.response() != null) {
                String pb = probe.response().bodyToString();
                unclaimed = ref.service().body() != null && ref.service().body().matcher(pb).find() ? ref.service() : Fingerprints.byBody(pb, ref.service());
            }
            if (unclaimed != null) v = Fingerprints.Verdict.VULNERABLE;
            evidence = unclaimed != null ? "\"unclaimed\" page of " + unclaimed.name() : probe == null ? "no response" : "exists (HTTP " + probe.response().statusCode() + ")";
        }
        if (v == Fingerprints.Verdict.NONE) return false;
        java.util.LinkedHashMap<String, HttpRequestResponse> msgs = new java.util.LinkedHashMap<>();
        msgs.put("Page", Issues.markResponse(page, ref.url()));
        if (probe != null) msgs.put("Probe", probe);
        if (refs != null) refs.add(new Object[]{nr.incrementAndGet(), ref.resource(), ref.service().name(), ref.executable() ? "script / frame" : "link / media",
                        Text.truncate(page.request().url(), 200), evidence, v.name()},
                v == Fingerprints.Verdict.VULNERABLE ? ResultsTable.RED : ResultsTable.ORANGE, msgs);
        try {
            api.siteMap().add(referenceIssue(ref, page, probe, evidence, v));
        } catch (Exception ignored) {
            // Community edition
        }
        return true;
    }

    static AuditIssue referenceIssue(References.Ref ref, HttpRequestResponse page, HttpRequestResponse probe, String evidence, Fingerprints.Verdict v) {
        boolean vuln = v == Fingerprints.Verdict.VULNERABLE;
        AuditIssueSeverity sev = ref.executable() ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM;
        if (!vuln) sev = AuditIssueSeverity.LOW;
        String detail = "This page references " + Issues.code(Text.truncate(ref.url(), 200)) + ", a <b>" + Text.html(ref.service().name())
                + "</b> resource (" + Issues.code(ref.resource()) + ") that " + (vuln ? "no longer exists" : "may no longer exist") + ": " + Text.html(evidence) + ".<br>"
                + (ref.executable()
                ? "The page <b>executes or embeds</b> it (script, frame, stylesheet): whoever registers the resource runs JavaScript in this origin for every visitor."
                : "The page links to it or loads it as media: whoever registers the resource controls what users reach or see (phishing, defacement, content spoofing).")
                + "<br>To confirm, register the same name on " + Text.html(ref.service().name()) + " — only with authorisation, and release it afterwards.";
        String fix = "Remove references to deprovisioned third-party resources, or re-claim the bucket / app. Serve scripts from origins you control and use Subresource Integrity.";
        String bg = "Broken link hijacking: when a page loads or links to a third-party resource (bucket, hosted page, app) that was deleted, anyone can register it on the provider and serve their own content in its place.";
        String name = "Broken link hijacking: " + (vuln ? "" : "possibly ") + "unclaimed " + ref.service().name() + " resource referenced";
        return probe == null
                ? Issues.issue(name, detail, fix, bg, page, sev, vuln ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE, Issues.markResponse(page, ref.url()))
                : Issues.issue(name, detail, fix, bg, page, sev, vuln ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE, Issues.markResponse(page, ref.url()), probe);
    }

    private final class Passive implements PassiveScanCheck {
        @Override public String checkName() { return "TakeoverWatch"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            if (!Net.ok(rr)) return AuditResult.auditResult();
            Fingerprints.Service body = Fingerprints.byBody(rr.response().bodyToString(), null);
            if (body == null) return AuditResult.auditResult();
            String host = rr.request().httpService().host();
            Dns.Result dns = Dns.resolve(host, dnsServer == null ? "" : dnsServer.getText());
            Fingerprints.Service cs = null;
            for (String c : dns.cnameChain()) if ((cs = Fingerprints.byCname(c)) != null) break;
            Fingerprints.Verdict v = Fingerprints.verdict(cs, dns.finalTargetNxdomain(), Fingerprints.byBody(rr.response().bodyToString(), cs));
            return AuditResult.auditResult(issue(rr, host, dns, cs, body, v));
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    private final class Watcher implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
            return RequestToBeSentAction.continueWith(r);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
            if (checkRefs != null && checkRefs.isSelected() && resp.toolSource().isFromTool(ToolType.PROXY)
                    && (!scopeOnly.isSelected() || resp.initiatingRequest().isInScope()) && textual(resp)) {
                HttpRequestResponse page = HttpRequestResponse.httpRequestResponse(resp.initiatingRequest(), resp);
                Workers.run(api, pool, () -> checkReferences(page));
            }
            if (auto != null && auto.isSelected() && resp.toolSource().isFromTool(ToolType.PROXY)) {
                HttpRequest req = resp.initiatingRequest();
                String host = req.httpService().host().toLowerCase();
                if ((!scopeOnly.isSelected() || req.isInScope()) && !host.matches("[\\d.]+|\\[.*]") && checked.add(host)) {
                    HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(req, resp);
                    Workers.run(api, pool, () -> check(host, rr, false));
                }
            }
            return ResponseReceivedAction.continueWith(resp);
        }
    }

    static boolean textual(burp.api.montoya.http.message.responses.HttpResponse r) {
        var mt = r.mimeType();
        return r.body().length() > 0 && (mt == burp.api.montoya.http.message.MimeType.HTML || mt == burp.api.montoya.http.message.MimeType.SCRIPT
                || mt == burp.api.montoya.http.message.MimeType.CSS || mt == burp.api.montoya.http.message.MimeType.JSON
                || mt == burp.api.montoya.http.message.MimeType.XML || mt == burp.api.montoya.http.message.MimeType.PLAIN_TEXT);
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            Set<String> hosts = new LinkedHashSet<>();
            for (HttpRequestResponse rr : sel) hosts.add(rr.request().httpService().host().toLowerCase());
            List<Component> items = new ArrayList<>();
            if (!hosts.isEmpty()) {
                JMenuItem it = new JMenuItem("TakeoverWatch: check host(s) " + Text.truncate(String.join(", ", hosts), 60));
                it.addActionListener(e -> hosts.forEach(h -> Workers.run(api, pool, () -> check(h, null, true))));
                items.add(it);
            }
            List<HttpRequestResponse> withResp = sel.stream().filter(Net::ok).toList();
            if (!withResp.isEmpty()) {
                JMenuItem bl = new JMenuItem("TakeoverWatch: check third-party resources referenced by selected response(s)");
                bl.addActionListener(e -> Workers.run(api, pool, () -> {
                    int f = 0;
                    for (HttpRequestResponse rr : withResp) f += checkReferences(rr);
                    api.logging().logToOutput("TakeoverWatch: " + f + " hijackable reference(s) in " + withResp.size() + " response(s).");
                }));
                items.add(bl);
            }
            JMenuItem all = new JMenuItem("TakeoverWatch: check every in-scope host in the site map");
            all.addActionListener(e -> Workers.run(api, pool, () -> {
                Set<String> hs = new LinkedHashSet<>();
                for (HttpRequestResponse rr : api.siteMap().requestResponses(node -> api.scope().isInScope(node.url()))) hs.add(rr.request().httpService().host().toLowerCase());
                api.logging().logToOutput("TakeoverWatch: checking " + hs.size() + " in-scope site map hosts"
                        + (hs.isEmpty() ? " (add the target to Target → Scope first)." : "."));
                hs.forEach(h -> Workers.run(api, pool, () -> check(h, null, true)));
            }));
            items.add(all);
            return items;
        }
    }
}
