package com.begdebekir.burp.takeoverwatch;

import javax.naming.NameNotFoundException;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;

/** CNAME lookups through the JDK's built-in DNS provider (no dependencies). */
public final class Dns {
    private Dns() {}

    public record Result(List<String> cnameChain, boolean finalTargetNxdomain, String error) {
        public String last() {
            return cnameChain.isEmpty() ? null : cnameChain.get(cnameChain.size() - 1);
        }
    }

    /**
     * Follows the CNAME chain of host (max 8 hops).
     *
     * @param server optional DNS server (e.g. "1.1.1.1"); empty = system resolver
     */
    public static Result resolve(String host, String server) {
        List<String> chain = new ArrayList<>();
        String current = host;
        DirContext ctx = null;
        try {
            Hashtable<String, String> env = new Hashtable<>();
            env.put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory");
            env.put("java.naming.provider.url", server == null || server.isBlank() ? "dns:" : "dns://" + server.trim());
            env.put("com.sun.jndi.dns.timeout.initial", "2000");
            env.put("com.sun.jndi.dns.timeout.retries", "2");
            ctx = new InitialDirContext(env);
            for (int hop = 0; hop < 8; hop++) {
                String cname = cname(ctx, current);
                if (cname == null) break;
                chain.add(cname);
                current = cname;
            }
        } catch (NamingException e) {
            return new Result(chain, false, e.getClass().getSimpleName() + ": " + e.getExplanation());
        } finally {
            if (ctx != null) {
                try {
                    ctx.close();
                } catch (NamingException ignored) {
                    // nothing to do
                }
            }
        }
        boolean nx = false;
        if (!chain.isEmpty()) nx = !resolves(chain.get(chain.size() - 1));
        return new Result(chain, nx, null);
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

    public static boolean resolves(String host) {
        try {
            InetAddress.getAllByName(host);
            return true;
        } catch (UnknownHostException e) {
            return false;
        }
    }
}
