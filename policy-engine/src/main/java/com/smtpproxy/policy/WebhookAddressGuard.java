package com.smtpproxy.policy;

import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.util.Timeout;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Duration;

/**
 * Keeps webhook requests (live alerts from the proxy and the management API's test send) off
 * internal addresses, so a tenant's policy cannot make our services call the cluster, the node
 * or the cloud metadata endpoint (SSRF).
 *
 * <p>Two layers:
 * <ul>
 *   <li>{@link #refusal(URI)} checks the URL up front and says why it is refused;</li>
 *   <li>{@link #httpClient} builds a client whose {@link DnsResolver} checks every address a
 *       name resolves to and hands only those checked addresses to the connection. The check and
 *       the connection use one DNS answer, so a name that resolves to a public address for the
 *       check and a private one for the connection (DNS rebinding) is refused too.</li>
 * </ul>
 * With {@code allowPrivate} on (development only) both layers let internal addresses through.
 */
public final class WebhookAddressGuard {

    /** Thrown by the guarded resolver when a name resolves to an internal address. */
    public static final class RefusedAddressException extends UnknownHostException {
        RefusedAddressException(String host) {
            super(host + " resolves to a private or internal address");
        }
    }

    public static final String PRIVATE_REFUSAL =
            "The host resolves to a private or internal address; webhooks must be reachable on the internet";

    private final boolean allowPrivate;
    private final DnsResolver resolver;

    public WebhookAddressGuard(boolean allowPrivate) {
        this.allowPrivate = allowPrivate;
        this.resolver = new DnsResolver() {
            @Override
            public InetAddress[] resolve(String host) throws UnknownHostException {
                InetAddress[] addresses = InetAddress.getAllByName(host);
                if (!allowPrivate) {
                    for (InetAddress a : addresses) {
                        if (!isPublic(a)) throw new RefusedAddressException(host);
                    }
                }
                return addresses;
            }

            @Override
            public String resolveCanonicalHostname(String host) throws UnknownHostException {
                return resolve(host)[0].getCanonicalHostName();
            }
        };
    }

    public boolean allowPrivate() {
        return allowPrivate;
    }

    /**
     * An HTTP client that connects only to addresses this guard accepts, follows no redirects
     * and never retries.
     */
    public CloseableHttpClient httpClient(Duration connectTimeout, Duration responseTimeout, int maxConnections) {
        return HttpClients.custom()
                .setConnectionManager(PoolingHttpClientConnectionManagerBuilder.create()
                        .setDnsResolver(resolver)
                        .setMaxConnTotal(maxConnections)
                        .setMaxConnPerRoute(maxConnections)
                        .setDefaultConnectionConfig(ConnectionConfig.custom()
                                .setConnectTimeout(Timeout.of(connectTimeout))
                                .setSocketTimeout(Timeout.of(responseTimeout))
                                .build())
                        .build())
                .setDefaultRequestConfig(RequestConfig.custom()
                        .setConnectionRequestTimeout(Timeout.of(responseTimeout))
                        .setResponseTimeout(Timeout.of(responseTimeout))
                        .setRedirectsEnabled(false)
                        .build())
                .disableRedirectHandling()
                .disableAutomaticRetries()
                .disableCookieManagement()
                .disableAuthCaching()
                .build();
    }

    /** @return why the URL may not be called, or null */
    public String refusal(URI uri) {
        String scheme = uri.getScheme();
        if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
            return "Only http and https URLs are allowed";
        }
        if (uri.getHost() == null) {
            return "The URL has no host";
        }
        if (uri.getRawUserInfo() != null) {
            return "Credentials in the URL are not supported";
        }
        if (allowPrivate) return null;
        try {
            resolver.resolve(uri.getHost());
        } catch (RefusedAddressException e) {
            return PRIVATE_REFUSAL;
        } catch (UnknownHostException e) {
            return "The host name does not resolve";
        }
        return null;
    }

    /** False for loopback, private, link-local, shared (CGNAT), multicast, unspecified and similar. */
    public static boolean isPublic(InetAddress a) {
        if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress()
                || a.isSiteLocalAddress() || a.isMulticastAddress()) {
            return false;
        }
        byte[] b = a.getAddress();
        if (a instanceof Inet4Address) {
            int o0 = b[0] & 0xff, o1 = b[1] & 0xff;
            if (o0 == 0) return false;                                   // 0.0.0.0/8
            if (o0 == 100 && o1 >= 64 && o1 < 128) return false;         // 100.64.0.0/10 shared
            if (o0 == 192 && o1 == 0 && (b[2] & 0xff) == 0) return false; // 192.0.0.0/24 protocol
            if (o0 == 198 && (o1 == 18 || o1 == 19)) return false;       // 198.18.0.0/15 benchmarking
            if (o0 >= 240) return false;                                 // reserved, broadcast
            return true;
        }
        if (a instanceof Inet6Address) {
            if ((b[0] & 0xfe) == 0xfc) return false;                     // fc00::/7 unique local
            // IPv4-mapped (::ffff:a.b.c.d) or NAT64 (64:ff9b::/96): judge the embedded IPv4 address.
            boolean mapped = isZero(b, 0, 10) && (b[10] & 0xff) == 0xff && (b[11] & 0xff) == 0xff;
            boolean nat64 = (b[0] & 0xff) == 0x00 && (b[1] & 0xff) == 0x64 && (b[2] & 0xff) == 0xff
                    && (b[3] & 0xff) == 0x9b && isZero(b, 4, 12);
            if (mapped || nat64) {
                try {
                    return isPublic(InetAddress.getByAddress(new byte[]{b[12], b[13], b[14], b[15]}));
                } catch (UnknownHostException e) {
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    private static boolean isZero(byte[] b, int from, int to) {
        for (int i = from; i < to; i++) if (b[i] != 0) return false;
        return true;
    }
}
