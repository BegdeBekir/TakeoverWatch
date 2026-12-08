package io.github.begdebekir.burp.takeoverwatch;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Subdomain takeover fingerprints (service CNAME suffixes + "unclaimed resource" page markers),
 * based on the community-maintained can-i-take-over-xyz research.
 */
public final class Fingerprints {
    private Fingerprints() {}

    /**
     * @param bodyNeedsCname true when the body marker is too generic to trust without a matching CNAME
     * @param nxdomain       true when a dangling (NXDOMAIN) CNAME target is itself the takeover signal
     */
    public record Service(String name, List<String> cnames, Pattern body, boolean bodyNeedsCname, boolean nxdomain) {}

    private static Service s(String name, List<String> cnames, String body, boolean needsCname, boolean nx) {
        return new Service(name, cnames, body == null ? null : Pattern.compile(body), needsCname, nx);
    }

    public static final List<Service> SERVICES = List.of(
            s("AWS S3", List.of("s3.amazonaws.com", "s3-website", ".s3.", ".s3-"), "<Code>NoSuchBucket</Code>|The specified bucket does not exist", false, false),
            s("Google Cloud Storage", List.of("storage.googleapis.com", "c.storage.googleapis.com"), "<Code>NoSuchBucket</Code>", false, false),
            s("GitHub Pages", List.of("github.io"), "There isn't a GitHub Pages site here\\.", false, false),
            s("Heroku", List.of("herokuapp.com", "herokudns.com", "herokussl.com"), "no-such-app\\.html|<title>No such app</title>", false, false),
            s("Microsoft Azure", List.of("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net",
                    "azureedge.net", "azure-api.net", "azurefd.net", "azurecontainer.io", "azurehdinsight.net", "redis.cache.windows.net",
                    "servicebus.windows.net", "search.windows.net", "database.windows.net", "azurecr.io"), "404 Web Site not found", true, true),
            s("Shopify", List.of("myshopify.com", "shops.myshopify.com"), "Sorry, this shop is currently unavailable\\.", false, false),
            s("Fastly", List.of("fastly.net"), "Fastly error: unknown domain", false, false),
            s("Ghost", List.of("ghost.io"), "Failed to resolve DNS path for this host|The thing you were looking for is no longer here", false, false),
            s("Pantheon", List.of("pantheonsite.io"), "The gods are wise, but do not know of the site which you seek\\.", false, false),
            s("Tumblr", List.of("domains.tumblr.com"), "Whatever you were looking for doesn't (?:currently )?exist at this address", false, false),
            s("WordPress.com", List.of("wordpress.com"), "Do you want to register .*\\.wordpress\\.com\\?", false, false),
            s("Zendesk", List.of("zendesk.com"), "Help Center Closed", false, false),
            s("Surge.sh", List.of("surge.sh"), "project not found", true, false),
            s("Bitbucket", List.of("bitbucket.io"), "Repository not found", true, false),
            s("Netlify", List.of("netlify.app", "netlify.com", "netlifyglobalcdn.com"), "Not Found - Request ID:", true, false),
            s("Vercel", List.of("vercel.app", "now.sh", "vercel-dns.com"), "DEPLOYMENT_NOT_FOUND|The deployment could not be found on Vercel", false, false),
            s("ReadMe", List.of("readme.io", "readmessl.com"), "Project doesnt exist\\.\\.\\. yet!", false, false),
            s("Webflow", List.of("proxy-ssl.webflow.com", "webflow.io"), "The page you are looking for doesn't exist or has been moved\\.", true, false),
            s("Help Scout", List.of("helpscoutdocs.com"), "No settings were found for this company:", false, false),
            s("Unbounce", List.of("unbouncepages.com"), "The requested URL was not found on this server\\.", true, false),
            s("Strikingly", List.of("s.strikinglydns.com", "strikinglydns.com"), "PAGE NOT FOUND\\.", true, false),
            s("Cargo Collective", List.of("cargocollective.com"), "If you're moving your domain away from Cargo you must make this configuration", false, false),
            s("Agile CRM", List.of("agilecrm.com"), "Sorry, this page is no longer available\\.", true, false),
            s("AWS Elastic Beanstalk", List.of("elasticbeanstalk.com"), null, false, true),
            s("Kinsta", List.of("kinsta.cloud"), "No Site For Domain", false, false),
            s("LaunchRock", List.of("launchrock.com"), "It looks like you may have taken a wrong turn somewhere\\.", false, false),
            s("ngrok", List.of("ngrok.io", "ngrok-free.app", "ngrok.app"), "Tunnel .*ngrok.* not found|ERR_NGROK_3200", false, false),
            s("Smartling", List.of("smartling.com"), "Domain is not configured", true, false),
            s("Uberflip", List.of("read.uberflip.com"), "The URL you've accessed does not provide a hub\\.", false, false),
            s("JetBrains YouTrack", List.of("myjetbrains.com"), "is not a registered InCloud YouTrack", false, false),
            s("Short.io", List.of("short.io"), "Link does not exist", true, false),
            s("Canny", List.of("canny.io"), "Company Not Found|There is no such company\\. Did you enter the right URL\\?", false, false),
            s("Gemfury", List.of("furyns.com"), "404: This page could not be found\\.", true, false),
            s("Frontify", List.of("frontify.com"), "404 - Page Not Found|Oops… looks like you got lost", true, false),
            s("Worksites", List.of("worksites.net"), "Hello! Sorry, but the website you&rsquo;re looking for doesn&rsquo;t exist\\.", false, false),
            s("Pingdom", List.of("stats.pingdom.com"), "Sorry, couldn&#8217;t find the status page|Sorry, couldn't find the status page", false, false),
            s("Read the Docs", List.of("readthedocs.io"), "is unknown to Read the Docs", false, false),
            s("Teamwork", List.of("teamwork.com"), "Oops - We didn't find your site\\.", false, false),
            s("Hatena Blog", List.of("hatenablog.com"), "404 Blog is not found", false, false),
            s("Intercom", List.of("custom.intercom.help"), "Uh oh\\. That page doesn't exist\\.", true, false),
            s("Help Juice", List.of("helpjuice.com"), "We could not find what you're looking for\\.", true, false),
            s("Helprace", List.of("helprace.com"), "HTTP_HOST not found", false, false),
            s("SmartJobBoard", List.of("smartjobboard.com"), "This job board website is either expired or its domain name is invalid\\.", false, false),
            s("Campaign Monitor", List.of("createsend.com"), "Trying to access your account\\?", true, false),
            s("Discourse", List.of("trydiscourse.com"), null, false, true));

    /** Service whose CNAME suffix matches (null if none). */
    public static Service byCname(String cname) {
        if (cname == null) return null;
        String c = cname.toLowerCase(Locale.ROOT).replaceAll("\\.$", "");
        for (Service s : SERVICES) {
            for (String suffix : s.cnames()) {
                if (suffix.startsWith(".") ? c.contains(suffix) : (c.equals(suffix) || c.endsWith("." + suffix) || (suffix.contains("-") && c.contains(suffix)))) return s;
            }
        }
        return null;
    }

    /** Service whose "unclaimed" page marker is in the body. Generic markers need cnameService to agree. */
    public static Service byBody(String body, Service cnameService) {
        if (body == null || body.isEmpty()) return null;
        for (Service s : SERVICES) {
            if (s.body() == null || !s.body().matcher(body).find()) continue;
            if (s.bodyNeedsCname() && s != cnameService) continue;
            return s;
        }
        return null;
    }

    public enum Verdict { VULNERABLE, LIKELY, POTENTIAL, NONE }

    /** Combines what we know about a host into a single verdict. */
    public static Verdict verdict(Service cnameService, boolean targetNxdomain, Service bodyService) {
        if (cnameService != null && bodyService == cnameService) return Verdict.VULNERABLE;
        if (cnameService != null && targetNxdomain) return Verdict.VULNERABLE;
        if (bodyService != null) return Verdict.LIKELY;
        if (cnameService != null) return Verdict.POTENTIAL;
        return Verdict.NONE;
    }
}
