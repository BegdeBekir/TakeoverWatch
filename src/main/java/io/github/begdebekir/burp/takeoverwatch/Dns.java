package io.github.begdebekir.burp.takeoverwatch;

import javax.naming.NameNotFoundException;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;

/**
 * DNS lookups through the JDK's built-in DNS provider (no dependencies).
 * <p>
 * Every lookup of one check goes through the same resolver. Many ISP and corporate resolvers answer non-existent names
 * with an address (NXDOMAIN hijacking), which would hide dangling records. That is detected and reported; lookups only
 * fall back to public resolvers when the user has explicitly enabled it (off by default, so no DNS traffic leaves the
 * configured network path without consent).
 */
public final class Dns {
    private Dns() {}

    static final String PUBLIC = "1.1.1.1 8.8.8.8 9.9.9.9";
    private static volatile Boolean systemHijacks;
    /** Opt-in: use {@link #PUBLIC} when the system resolver hijacks NXDOMAIN. Off by default. */
    static volatile boolean publicFallback;

    public static void setPublicFallback(boolean on) { publicFallback = on; }
    private static volatile long hijackCheckedAt;

    public record Result(List<String> cnameChain, boolean finalTargetNxdomain, String error, String resolver) {
        public Result(List<String> cnameChain, boolean finalTargetNxdomain, String error) { this(cnameChain, finalTargetNxdomain, error, ""); }

        public String last() {
            return cnameChain.isEmpty() ? null : cnameChain.get(cnameChain.size() - 1);
        }
    }

    static String providerUrl(String servers) {
        if (servers == null || servers.isBlank()) return "dns:";
        StringBuilder sb = new StringBuilder();
        for (String s : servers.trim().split("[,\\s]+")) if (!s.isBlank()) sb.append(sb.length() == 0 ? "" : " ").append("dns://").append(s.trim());
        return sb.toString();
    }

    static DirContext context(String servers) throws NamingException {
        Hashtable<String, String> env = new Hashtable<>();
        env.put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory");
        env.put("java.naming.provider.url", providerUrl(servers));
        env.put("com.sun.jndi.dns.timeout.initial", "2000");
        env.put("com.sun.jndi.dns.timeout.retries", "2");
        return new InitialDirContext(env);
    }

    /** The resolver to use: the configured one, else the system resolver (public resolvers only if opted in and it hijacks). */
    public static String effectiveServer(String configured) {
        if (configured != null && !configured.isBlank()) return configured.trim();
        if (systemHijacks == null || System.currentTimeMillis() - hijackCheckedAt > 600_000) {
            boolean hijack = false;
            try {
                DirContext ctx = context("");
                try {
                    byte[] b = new byte[8];
                    new SecureRandom().nextBytes(b);
                    StringBuilder label = new StringBuilder("tw-nx-");
                    for (byte x : b) label.append(Integer.toHexString(x & 0xff));
                    hijack = exists(ctx, label + ".com") || exists(ctx, label + ".net");
                } finally {
                    ctx.close();
                }
            } catch (NamingException ignored) {
                // resolver unusable: treat as not hijacking, lookups will report the error
            }
            systemHijacks = hijack;
            hijackCheckedAt = System.currentTimeMillis();
        }
        return systemHijacks && publicFallback ? PUBLIC : "";
    }

    /** True when the system resolver was found to answer non-existent names. */
    public static boolean systemResolverHijacks() {
        return Boolean.TRUE.equals(systemHijacks);
    }

    /**
     * Follows the CNAME chain of host (max 8 hops) and checks whether the final target exists.
     *
     * @param server optional DNS server(s), e.g. "1.1.1.1" or "10.0.0.2:5353"; empty = system resolver (with hijack detection)
     */
    public static Result resolve(String host, String server) {
        List<String> chain = new ArrayList<>();
        String srv = effectiveServer(server);
        String current = host;
        DirContext ctx = null;
        try {
            ctx = context(srv);
            for (int hop = 0; hop < 8; hop++) {
                String cname = cname(ctx, current);
                if (cname == null || chain.contains(cname)) break;
                chain.add(cname);
                current = cname;
            }
            boolean nx = !chain.isEmpty() && !exists(ctx, chain.get(chain.size() - 1));
            return new Result(chain, nx, null, srv.isEmpty() ? "system" : srv);
        } catch (NamingException e) {
            return new Result(chain, false, e.getClass().getSimpleName() + ": " + e.getExplanation(), srv.isEmpty() ? "system" : srv);
        } finally {
            if (ctx != null) {
                try {
                    ctx.close();
                } catch (NamingException ignored) {
                    // nothing to do
                }
            }
        }
    }

    private static String cname(DirContext ctx, String name) throws NamingException {
        try {
            Attributes attrs = ctx.getAttributes(name, new String[]{"CNAME"});
            Attribute a = attrs.get("CNAME");
            if (a == null || a.size() == 0) return null;
            return a.get(0).toString().replaceAll("\\.$", "").toLowerCase();
        } catch (NameNotFoundException e) {
            return null;
        }
    }

    /** Does the name have an address (A / AAAA), directly or through its own CNAMEs? */
    static boolean exists(DirContext ctx, String name) throws NamingException {
        try {
            Attributes attrs = ctx.getAttributes(name, new String[]{"A", "AAAA"});
            Attribute a = attrs.get("A");
            Attribute aaaa = attrs.get("AAAA");
            if ((a != null && a.size() > 0) || (aaaa != null && aaaa.size() > 0)) return true;
            String c = cname(ctx, name);
            return c != null && !c.equals(name) && exists(ctx, c);
        } catch (NameNotFoundException e) {
            return false;
        }
    }

    /** Does host resolve to an address through the given resolver (same rules as {@link #resolve})? */
    public static boolean resolves(String host, String server) {
        try {
            DirContext ctx = context(effectiveServer(server));
            try {
                return exists(ctx, host);
            } finally {
                ctx.close();
            }
        } catch (NamingException e) {
            return false;
        }
    }

    /** System resolution (what the browser / Burp will do). */
    public static boolean resolves(String host) {
        try {
            java.net.InetAddress.getAllByName(host);
            return true;
        } catch (java.net.UnknownHostException e) {
            return false;
        }
    }
}
