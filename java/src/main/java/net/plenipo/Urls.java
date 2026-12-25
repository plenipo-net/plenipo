package net.plenipo;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The two URL checks of the mandate rules. The TypeScript library uses the WHATWG URL parser: a catalog URI must
 * be already in the form that parser writes back ({@code href}), a status list URI must only parse as https.
 * These checks accept the same URIs for the forms a platform writes, and refuse the rest.
 */
final class Urls {
    private static final Pattern URL = Pattern.compile("([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)(\\?[^#]*)?(#.*)?", Pattern.DOTALL);
    private static final Pattern LABEL = Pattern.compile("[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?");
    private static final Pattern PORT = Pattern.compile("[1-9][0-9]{0,4}");

    private Urls() {}

    /** An https URL with a host, as {@code new URL(uri).protocol === 'https:'} accepts it for the forms in use. */
    static boolean isHttpsUrl(String uri) {
        Matcher m = URL.matcher(uri);
        if (!m.matches() || !m.group(1).toLowerCase(Locale.ROOT).equals("https")) return false;
        String authority = m.group(2);
        int at = authority.lastIndexOf('@');
        String hostPort = at >= 0 ? authority.substring(at + 1) : authority;
        int colon = hostPort.lastIndexOf(':');
        String host = colon >= 0 && !hostPort.endsWith("]") ? hostPort.substring(0, colon) : hostPort;
        if (colon >= 0 && !hostPort.endsWith("]")) {
            String port = hostPort.substring(colon + 1);
            if (!port.isEmpty() && (!port.chars().allMatch(c -> c >= '0' && c <= '9') || port.length() > 5 || Integer.parseInt(port) > 65535)) return false;
        }
        if (host.isEmpty()) return false;
        for (int i = 0; i < uri.length(); i++) {
            char c = uri.charAt(i);
            if (c <= 0x20 || c == 0x7f) return false;
        }
        return !host.contains(" ") && !host.contains("\\");
    }

    /** An https URL without credentials or fragment, already in the form the WHATWG parser writes back. */
    static boolean isNormalHttpsUrl(String uri) {
        if (uri.length() > 2048) return false;
        for (int i = 0; i < uri.length(); i++) {
            char c = uri.charAt(i);
            if (c <= 0x20 || c >= 0x7f || c == '\\' || c == '#') return false;
        }
        Matcher m = URL.matcher(uri);
        if (!m.matches() || !m.group(1).equals("https")) return false;
        String authority = m.group(2), path = m.group(3), query = m.group(4);
        if (authority.contains("@")) return false;
        String host = authority;
        int colon = authority.indexOf(':');
        if (colon >= 0) {
            host = authority.substring(0, colon);
            String port = authority.substring(colon + 1);
            if (!PORT.matcher(port).matches() || Integer.parseInt(port) > 65535 || port.equals("443")) return false;
        }
        if (host.isEmpty() || host.endsWith(".") || host.startsWith(".")) return false;
        for (String label : host.split("\\.", -1)) if (!LABEL.matcher(label).matches()) return false;
        if (isNumericHost(host)) return false;
        if (!path.startsWith("/")) return false;
        for (String seg : path.substring(1).split("/", -1)) {
            String s = seg.toLowerCase(Locale.ROOT);
            if (s.equals(".") || s.equals("..") || s.equals("%2e") || s.equals(".%2e") || s.equals("%2e.") || s.equals("%2e%2e")) return false;
        }
        for (char c : path.toCharArray()) if ("\"<>`{}^|".indexOf(c) >= 0) return false;
        if (query != null) for (char c : query.toCharArray()) if ("\"<>'".indexOf(c) >= 0) return false;
        return true;
    }

    /** A host the WHATWG parser would rewrite as an IPv4 address (decimal, octal or hex parts): refused. */
    private static boolean isNumericHost(String host) {
        String last = host.substring(host.lastIndexOf('.') + 1);
        boolean numeric = !last.isEmpty() && (last.chars().allMatch(c -> c >= '0' && c <= '9') || last.matches("0x[0-9a-f]*"));
        // A dotted-decimal address already in its shortest form is written back unchanged.
        return numeric && !host.matches("((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])");
    }
}
