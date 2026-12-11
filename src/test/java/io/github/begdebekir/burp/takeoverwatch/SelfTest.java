package io.github.begdebekir.burp.takeoverwatch;

import io.github.begdebekir.burp.test.T;

public class SelfTest {
    public static void main(String[] args) {
        T.eq("GitHub Pages CNAME", "GitHub Pages", Fingerprints.byCname("acme.github.io.").name());
        T.eq("S3 website CNAME", "AWS S3", Fingerprints.byCname("assets.acme.com.s3-website-us-east-1.amazonaws.com").name());
        T.eq("S3 CNAME", "AWS S3", Fingerprints.byCname("bucket.s3.amazonaws.com").name());
        T.eq("Azure CNAME", "Microsoft Azure", Fingerprints.byCname("acme-prod.azurewebsites.net").name());
        T.eq("Heroku CNAME", "Heroku", Fingerprints.byCname("shielded-sea-1234.herokuapp.com").name());
        T.check("ELB is not S3", Fingerprints.byCname("my-lb-123.eu-west-1.elb.amazonaws.com") == null);
        T.check("unknown CNAME", Fingerprints.byCname("edge.acme-cdn.net") == null);
        T.check("lookalike domain is not GitHub", Fingerprints.byCname("notgithub.io") == null);

        Fingerprints.Service gh = Fingerprints.byBody("<h1>404</h1><p>There isn't a GitHub Pages site here.</p>", null);
        T.eq("GitHub body marker", "GitHub Pages", gh == null ? null : gh.name());
        T.check("S3 body marker", Fingerprints.byBody("<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>", null) != null);
        T.check("generic marker needs CNAME", Fingerprints.byBody("Repository not found", null) == null);
        Fingerprints.Service bb = Fingerprints.byCname("acme.bitbucket.io");
        T.check("generic marker with CNAME", Fingerprints.byBody("Repository not found", bb) == bb);
        T.check("normal page", Fingerprints.byBody("<html>Welcome to ACME</html>", null) == null);

        T.eq("CNAME + marker = VULNERABLE", Fingerprints.Verdict.VULNERABLE, Fingerprints.verdict(gh, false, gh));
        T.eq("CNAME + NXDOMAIN = VULNERABLE", Fingerprints.Verdict.VULNERABLE, Fingerprints.verdict(Fingerprints.byCname("x.azurewebsites.net"), true, null));
        T.eq("marker only = LIKELY", Fingerprints.Verdict.LIKELY, Fingerprints.verdict(null, false, gh));
        T.eq("CNAME only = POTENTIAL", Fingerprints.Verdict.POTENTIAL, Fingerprints.verdict(gh, false, null));
        T.eq("nothing = NONE", Fingerprints.Verdict.NONE, Fingerprints.verdict(null, false, null));
        T.check("localhost resolves", Dns.resolves("localhost"));
        T.check("45 services", Fingerprints.SERVICES.size() >= 45);
        T.check("Read the Docs by CNAME", Fingerprints.byCname("docs.readthedocs.io.") != null && Fingerprints.byCname("docs.readthedocs.io.").name().equals("Read the Docs"));
        T.check("Intercom body needs CNAME", Fingerprints.byBody("Uh oh. That page doesn't exist.", null) == null);
        T.check("Discourse dangling CNAME = vulnerable", Fingerprints.verdict(Fingerprints.byCname("forum.trydiscourse.com"), true, null) == Fingerprints.Verdict.VULNERABLE);
        T.eq("provider url: system", "dns:", Dns.providerUrl(""));
        T.eq("provider url: list", "dns://1.1.1.1 dns://8.8.8.8", Dns.providerUrl(" 1.1.1.1, 8.8.8.8 "));
        T.check("public fallback resolvers configured", Dns.providerUrl(Dns.PUBLIC).split(" ").length == 3);
        T.check("public fallback is opt-in (off by default)", !Dns.publicFallback);
        T.check("without opt-in, never the public resolvers", !Dns.PUBLIC.equals(Dns.effectiveServer("")));
        T.eq("configured server wins", "10.0.0.2", Dns.effectiveServer(" 10.0.0.2 "));
        T.done();
    }
}
