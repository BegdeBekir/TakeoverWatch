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
    private JCheckBox auto;
    private JCheckBox scopeOnly;
    private JTextField dnsServer;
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
        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("TakeoverWatch — subdomain takeover detector",
                "Follows each host's CNAME chain, flags records that point to " + Fingerprints.SERVICES.size()
                        + " takeover-prone services, detects dangling (NXDOMAIN) targets and \"unclaimed resource\" pages. Paste a subdomain list below to bulk-check."), BorderLayout.NORTH);
        top.add(Ui.stack(Ui.row(auto, scopeOnly, new JLabel("DNS server:"), dnsServer),
                Ui.titled("Hosts to check (one per line)", Ui.scroll(hostList)), Ui.row(check)), BorderLayout.SOUTH);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(table, BorderLayout.CENTER);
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
            api.logging().logToOutput("TakeoverWatch: the system DNS resolver answers non-existent names (NXDOMAIN hijacking); using public resolvers " + Dns.PUBLIC + " instead.");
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
