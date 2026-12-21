package org.joychou.security;

import org.joychou.config.WebConfig;
import org.joychou.security.ssrf.SSRFChecker;
import org.joychou.security.ssrf.SocketHook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.expression.ConstructorResolver;
import org.springframework.expression.EvaluationException;
import org.springframework.expression.MethodResolver;
import org.springframework.expression.PropertyAccessor;
import org.springframework.expression.TypeLocator;
import org.springframework.expression.spel.SpelEvaluationException;
import org.springframework.expression.spel.SpelMessage;
import org.springframework.expression.spel.support.StandardEvaluationContext;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;


public class SecurityUtil {

    private static final Pattern FILTER_PATTERN = Pattern.compile("^[a-zA-Z0-9_/\\.-]+$");
    private static final Pattern CMD_ARG_PATTERN = Pattern.compile("^[a-zA-Z0-9_/.=:-]+$");
    private static final Pattern HOST_HEADER_PATTERN = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?$");
    private static final Pattern SCRIPT_URL_PATTERN = Pattern.compile("^https?://[a-zA-Z0-9._~:/?&=%#+,-]+$");
    private static final Set<String> ALLOWED_COMMANDS = Collections.unmodifiableSet(new HashSet<>(
            Arrays.asList("whoami", "id", "date", "pwd", "hostname", "uname", "uptime", "ls", "echo")));
    private static Logger logger = LoggerFactory.getLogger(SecurityUtil.class);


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


    /**
     * Resolve an untrusted relative path against a base directory and make sure the result
     * stays inside that directory (rejects "..", absolute paths, NUL bytes and symlink escapes).
     *
     * @param baseDir  trusted base directory
     * @param userPath untrusted path, relative to baseDir
     * @return normalized absolute path that is contained in baseDir
     * @throws IOException if the path is empty, malformed or escapes baseDir
     */
    public static Path resolveInBaseDir(String baseDir, String userPath) throws IOException {
        if (userPath == null || userPath.isEmpty() || userPath.indexOf('\0') != -1) {
            throw new IOException("Illegal file path");
        }
        try {
            Path base = Paths.get(baseDir).toAbsolutePath().normalize();
            Path candidate = base.resolve(userPath).normalize();
            if (!candidate.startsWith(base) || candidate.equals(base)) {
                throw new IOException("Illegal file path");
            }
            if (Files.exists(candidate)) {
                // resolve symlinks so a link inside baseDir cannot point outside of it
                Path realBase = base.toRealPath();
                Path real = candidate.toRealPath();
                if (!real.startsWith(realBase)) {
                    throw new IOException("Illegal file path");
                }
                return real;
            }
            return candidate;
        } catch (InvalidPathException e) {
            throw new IOException("Illegal file path", e);
        }
    }


    /**
     * Reduce an untrusted (uploaded) file name to a safe base name: any directory part
     * (both "/" and "\\") is dropped.
     *
     * @param originalName name supplied by the client
     * @return the base name, or null if nothing safe is left
     */
    public static String safeBaseName(String originalName) {
        if (originalName == null || originalName.indexOf('\0') != -1) {
            return null;
        }
        int idx = Math.max(originalName.lastIndexOf('/'), originalName.lastIndexOf('\\'));
        String name = originalName.substring(idx + 1);
        if (name.isEmpty() || name.equals(".") || name.equals("..")) {
            return null;
        }
        return name;
    }


    public static String cmdFilter(String input) {
        if (input == null || !FILTER_PATTERN.matcher(input).matches()) {
            return null;
        }

        return input;
    }


    /**
     * Turn an untrusted command line into an argv array that is safe to hand to
     * {@link ProcessBuilder} / {@code Runtime.exec(String[])} (never through a shell).
     * The program must be one of {@link #ALLOWED_COMMANDS} (bare name, no path) and every
     * argument may only contain <code>a-zA-Z0-9_/.=:-</code>, so no shell meta characters,
     * quotes, whitespace or variable expansion can reach the process.
     *
     * @param cmd untrusted command line
     * @return argv, or null if the program is not allowlisted or an argument is illegal
     */
    public static String[] parseAllowedCommand(String cmd) {
        if (cmd == null) {
            return null;
        }
        String trimmed = cmd.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String[] argv = trimmed.split("\\s+");
        if (!ALLOWED_COMMANDS.contains(argv[0])) {
            return null;
        }
        for (int i = 1; i < argv.length; i++) {
            if (!CMD_ARG_PATTERN.matcher(argv[i]).matches()) {
                return null;
            }
        }
        return argv;
    }


    /**
     * Validate an untrusted host (Host header style, <code>name[:port]</code>) before it is used as
     * a single process argument. It cannot start with "-" so it can never be read as an option.
     *
     * @param host untrusted host
     * @return the host if it is a plain hostname/IPv4 with optional port, otherwise null
     */
    public static String hostFilter(String host) {
        if (host == null || !HOST_HEADER_PATTERN.matcher(host).matches()) {
            return null;
        }
        return host;
    }


    /**
     * Build a SpEL evaluation context that only allows literals and operators: no type references
     * (<code>T(..)</code>), no constructors, no method calls, no property access and no bean
     * references. Equivalent to Spring's SimpleEvaluationContext, which is not available in the
     * Spring version used by this project.
     *
     * @return restricted evaluation context
     */
    public static StandardEvaluationContext restrictedSpelContext() {
        StandardEvaluationContext context = new StandardEvaluationContext();
        context.setTypeLocator(new TypeLocator() {
            @Override
            public Class<?> findType(String typeName) throws EvaluationException {
                throw new SpelEvaluationException(SpelMessage.TYPE_NOT_FOUND, typeName);
            }
        });
        context.setConstructorResolvers(new ArrayList<ConstructorResolver>());
        context.setMethodResolvers(new ArrayList<MethodResolver>());
        context.setPropertyAccessors(new ArrayList<PropertyAccessor>());
        context.setBeanResolver(null);
        return context;
    }


    /**
     * Strictly validate a script URL that is going to be loaded by a script engine: only
     * http(s), only characters that cannot break out of a string literal, and the host must
     * pass {@link #checkURL(String)} (safe domain allowlist / block list).
     *
     * @param url untrusted url
     * @return the url if safe, otherwise null
     */
    public static String checkScriptURL(String url) {
        if (url == null || !SCRIPT_URL_PATTERN.matcher(url).matches()) {
            return null;
        }
        return checkURL(url);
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