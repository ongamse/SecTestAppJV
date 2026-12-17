package org.joychou.security;

import org.joychou.config.WebConfig;
import org.joychou.security.ssrf.SSRFChecker;
import org.joychou.security.ssrf.SocketHook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.regex.Pattern;


public class SecurityUtil {

    private static final Pattern FILTER_PATTERN = Pattern.compile("^[a-zA-Z0-9_/\\.-]+$");
    private static final java.util.Set<String> ALLOWED_COMMANDS = new java.util.HashSet<String>(
            java.util.Arrays.asList("whoami", "id", "date", "uname", "hostname", "pwd", "uptime", "ls"));
    private static Logger logger = LoggerFactory.getLogger(SecurityUtil.class);


    /**
     * Remove CR, LF and NUL characters from a value before it is written into an HTTP header,
     * which prevents CRLF (response splitting) injection.
     *
     * @param value untrusted header value
     * @return the value without CR/LF/NUL; null stays null
     */
    public static String sanitizeHeaderValue(String value) {
        if (value == null) {
            return null;
        }
        return value.replaceAll("[\\r\\n\\u0000]", "");
    }


    /**
     * Determine if the URL starts with HTTP.
     *
     * @param url url
     * @return true or false
     */
    public static boolean isHttp(String url) {
        return url.startsWith("http://") || url.startsWith("https://");
    }


    /**
     * Get http url host.
     *
     * @param url url
     * @return host
     */
    public static String gethost(String url) {
        try {
            URI uri = new URI(url);
            return uri.getHost().toLowerCase();
        } catch (URISyntaxException e) {
            return "";
        }
    }


    /**
     * 同时支持一级域名和多级域名，相关配置在resources目录下url/url_safe_domain.xml文件。
     * 优先判断黑名单，如果满足黑名单return null。
     *
     * @param url the url need to check
     * @return Safe url returns original url; Illegal url returns null;
     */
    public static String checkURL(String url) {

        if (null == url){
            return null;
        }

        ArrayList<String> safeDomains = WebConfig.getSafeDomains();
        ArrayList<String> blockDomains = WebConfig.getBlockDomains();

        try {
            String host = gethost(url);

            // 必须http/https
            if (!isHttp(url)) {
                return null;
            }

            // 如果满足黑名单返回null
            if (blockDomains.contains(host)){
                return null;
            }
            for(String blockDomain: blockDomains) {
                if(host.endsWith("." + blockDomain)) {
                    return null;
                }
            }

            // 支持多级域名
            if (safeDomains.contains(host)){
                return url;
            }

            // 支持一级域名
            for(String safedomain: safeDomains) {
                if(host.endsWith("." + safedomain)) {
                    return url;
                }
            }
            return null;
        } catch (NullPointerException e) {
            logger.error(e.toString());
            return null;
        }
    }


    /**
     * Validate a CORS request origin against the safe-domain allowlist ({@link #checkURL(String)}).
     * Only a bare origin (scheme://host[:port], no user info, path, query or fragment) is accepted,
     * so the returned value is safe to echo in <code>Access-Control-Allow-Origin</code>.
     *
     * @param origin value of the request Origin header
     * @return the origin if it is allowlisted; otherwise null
     */
    public static String safeCorsOrigin(String origin) {
        if (origin == null || checkURL(origin) == null) {
            return null;
        }
        try {
            URI uri = new URI(origin);
            if (uri.getHost() == null || uri.getUserInfo() != null || uri.getQuery() != null
                    || uri.getFragment() != null
                    || (uri.getRawPath() != null && !uri.getRawPath().isEmpty())) {
                return null;
            }
        } catch (URISyntaxException e) {
            return null;
        }
        return sanitizeHeaderValue(origin);
    }


    /**
     * Validate a user supplied redirect target. Only two forms are accepted:
     * <ul>
     *   <li>a same-site absolute path (<code>/foo/bar</code>, never <code>//host</code> or <code>/\host</code>);</li>
     *   <li>an http/https url whose strictly parsed host passes {@link #checkURL(String)} and which
     *       carries no user info.</li>
     * </ul>
     * Backslashes, whitespace and control characters are always rejected, so the host cannot be
     * interpreted differently by the browser than by the server.
     *
     * @param url the redirect target
     * @return the original url if it is safe to redirect to; otherwise null
     */
    public static String safeRedirectUrl(String url) {
        if (url == null || url.isEmpty()) {
            return null;
        }
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c == '\\' || c <= 0x20 || c == 0x7f) {
                return null;
            }
        }
        if (url.charAt(0) == '/') {
            if (url.length() > 1 && url.charAt(1) == '/') {
                return null;
            }
            return url;
        }
        if (checkURL(url) == null) {
            return null;
        }
        try {
            URI uri = new URI(url);
            if (uri.getUserInfo() != null || uri.getHost() == null) {
                return null;
            }
        } catch (URISyntaxException e) {
            return null;
        }
        return url;
    }


    /**
     * 通过自定义白名单域名处理SSRF漏洞。如果URL范围收敛，强烈建议使用该方案。
     * 这是最简单也最有效的修复方式。因为SSRF都是发起URL请求时造成，大多数场景是图片场景，一般图片的域名都是CDN或者OSS等，所以限定域名白名单即可完成SSRF漏洞修复。
     *
     * @author JoyChou @ 2020-03-30
     * @param url 需要校验的url
     * @return Safe url returns true. Dangerous url returns false.
     */
    public static boolean checkSSRFByWhitehosts(String url) {
        return SSRFChecker.checkURLFckSSRF(url);
    }


    /**
     * 解析URL的IP，判断IP是否是内网IP。如果有重定向跳转，循环解析重定向跳转的IP。不建议使用该方案。
     *
     * 存在的问题：
     *   1、会主动发起请求，可能会有性能问题
     *   2、设置重定向跳转为第一次302不跳转，第二次302跳转到内网IP 即可绕过该防御方案
     *   3、TTL设置为0会被绕过
     *
     * @param url check的url
     * @return 安全返回true，危险返回false
     */
    @Deprecated
    public static boolean checkSSRF(String url) {
        int checkTimes = 10;
        return SSRFChecker.checkSSRF(url, checkTimes);
    }


    /**
     * 不能使用白名单的情况下建议使用该方案。前提是禁用重定向并且TTL默认不为0。
     *
     * 存在问题：
     *  1、TTL为0会被绕过
     *  2、使用重定向可绕过
     *
     * @param url The url that needs to check.
     * @return Safe url returns true. Dangerous url returns false.
     */
    public static boolean checkSSRFWithoutRedirect(String url) {
        if(url == null) {
            return false;
        }
        return !SSRFChecker.isInternalIpByUrl(url);
    }

    /**
     * Validate a url before making an outbound request: http/https only and every resolved
     * address must be public. Callers must also disable redirects.
     *
     * @param url The url that needs to check.
     * @return Safe url returns true. Dangerous url returns false.
     */
    public static boolean isSafeOutboundUrl(String url) {
        return SSRFChecker.isSafeOutboundUrl(url);
    }

    /**
     * Validate a user supplied JDBC url before {@link java.sql.DriverManager#getConnection(String)}.
     * The url must be <code>jdbc:&lt;subprotocol&gt;://host[:port][,host[:port]...]/dbname</code> with
     * a plain database name (no <code>?</code> / <code>;</code> driver properties, which can load
     * arbitrary classes or files) and every host must resolve to public addresses only.
     *
     * @param jdbcUrl     the jdbc url
     * @param subprotocol expected subprotocol, e.g. postgresql or db2
     * @return true if the url may be connected to
     */
    public static boolean isSafeJdbcUrl(String jdbcUrl, String subprotocol) {
        String prefix = "jdbc:" + subprotocol + "://";
        if (jdbcUrl == null || !jdbcUrl.startsWith(prefix)) {
            return false;
        }
        String rest = jdbcUrl.substring(prefix.length());
        int slash = rest.indexOf('/');
        if (slash <= 0) {
            return false;
        }
        String authority = rest.substring(0, slash);
        String database = rest.substring(slash + 1);
        if (!database.matches("[A-Za-z0-9_.-]*")) {
            return false;
        }
        try {
            for (String hostPort : authority.split(",", -1)) {
                URI uri = new URI("http://" + hostPort);
                if (uri.getHost() == null || uri.getUserInfo() != null || uri.getPath() != null && !uri.getPath().isEmpty()
                        || !hostPort.equals(uri.getAuthority())) {
                    return false;
                }
                if (!SSRFChecker.isPublicHost(uri.getHost())) {
                    return false;
                }
            }
        } catch (URISyntaxException e) {
            return false;
        }
        return true;
    }

    /**
     * Check ssrf by hook socket. Start socket hook.
     *
     * @author liergou @ 2020-04-04 02:15
     */
    public static void startSSRFHook() throws IOException {
        SocketHook.startHook();
    }

    /**
     * Close socket hook.
     *
     * @author liergou @ 2020-04-04 02:15
     **/
    public static void stopSSRFHook(){
        SocketHook.stopHook();
    }



    /**
     * Filter file path to prevent path traversal vulns.
     *
     * @param filepath file path
     * @return illegal file path return null
     */
    public static String pathFilter(String filepath) {
        String temp = filepath;

        // use while to sovle multi urlencode
        while (temp.indexOf('%') != -1) {
            try {
                temp = URLDecoder.decode(temp, "utf-8");
            } catch (UnsupportedEncodingException e) {
                logger.info("Unsupported encoding exception: " + filepath);
                return null;
            } catch (Exception e) {
                logger.info(e.toString());
                return null;
            }
        }

        if (temp.contains("..") || temp.charAt(0) == '/') {
            return null;
        }

        return filepath;
    }


    public static String cmdFilter(String input) {
        if (!FILTER_PATTERN.matcher(input).matches()) {
            return null;
        }

        return input;
    }


    /**
     * Parse a user supplied command line into an argv list that is safe to hand to
     * {@link ProcessBuilder} (no shell). The executable must be in a fixed allowlist and every
     * argument must match {@link #FILTER_PATTERN}.
     *
     * @param cmd whitespace separated command line
     * @return argv list, or null if the command is not allowed
     */
    public static java.util.List<String> parseAllowedCommand(String cmd) {
        if (cmd == null || cmd.trim().isEmpty()) {
            return null;
        }
        String[] tokens = cmd.trim().split("\\s+");
        if (!ALLOWED_COMMANDS.contains(tokens[0])) {
            return null;
        }
        java.util.List<String> argv = new ArrayList<String>();
        argv.add(tokens[0]);
        for (int i = 1; i < tokens.length; i++) {
            if (cmdFilter(tokens[i]) == null) {
                return null;
            }
            argv.add(tokens[i]);
        }
        return argv;
    }


    /**
     * 过滤mybatis中order by不能用#的情况。
     * 严格限制用户输入只能包含<code>a-zA-Z0-9_-.</code>字符。
     *
     * @param sql sql
     * @return 安全sql，否则返回null
     */
    public static String sqlFilter(String sql) {
        if (!FILTER_PATTERN.matcher(sql).matches()) {
            return null;
        }
        return sql;
    }

    /**
     * 将非<code>0-9a-zA-Z/-.</code>的字符替换为空
     *
     * @param str 字符串
     * @return 被过滤的字符串
     */
    public static String replaceSpecialStr(String str) {
        StringBuilder sb = new StringBuilder();
        str = str.toLowerCase();
        for(int i = 0; i < str.length(); i++) {
            char ch = str.charAt(i);
            // 如果是0-9
            if (ch >= 48 && ch <= 57 ){
                sb.append(ch);
            }
            // 如果是a-z
            else if(ch >= 97 && ch <= 122) {
                sb.append(ch);
            }
            else if(ch == '/' || ch == '.' || ch == '-'){
                sb.append(ch);
            }
        }

        return sb.toString();
    }

    public static void main(String[] args) {
    }

}