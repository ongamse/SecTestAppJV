package org.joychou.controller;

import org.apache.commons.lang.StringUtils;
import org.joychou.util.WebUtils;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Java get real ip. More details: https://joychou.org/web/how-to-get-real-ip.html
 *
 * @author JoyChou @ 2017-12-29
 */
@RestController
@RequestMapping("/ip")
public class IPForge {

    // no any proxy
    @RequestMapping("/noproxy")
    public static String noProxy(HttpServletRequest request) {
        return request.getRemoteAddr();
    }


    /**
     * proxy_set_header X-Real-IP $remote_addr;
     * proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for
     * if code used X-Forwarded-For to get ip, the code must be vulnerable.
     */
    @RequestMapping("/proxy")
    @ResponseBody
    public static String proxy(HttpServletRequest request) {
        String ip = resolveClientIp(request);
        if (StringUtils.isNotBlank(ip)) {
            // encode before it is written into the response body
            return WebUtils.htmlEscape(ip);
        }
        return "";
    }

    /**
     * Name of the system property / environment variable listing the trusted reverse proxies
     * (comma separated exact peer IPs). Fail closed: when unset, no proxy is trusted.
     */
    static final String TRUSTED_PROXIES_PROP = "joychou.trusted.proxies";
    static final String TRUSTED_PROXIES_ENV = "JOYCHOU_TRUSTED_PROXIES";

    private static final Pattern IP_LITERAL = Pattern.compile("^[0-9A-Fa-f:.]{2,45}$");

    private static Set<String> trustedProxies() {
        String cfg = System.getProperty(TRUSTED_PROXIES_PROP);
        if (StringUtils.isBlank(cfg)) {
            cfg = System.getenv(TRUSTED_PROXIES_ENV);
        }
        Set<String> trusted = new HashSet<String>();
        if (StringUtils.isNotBlank(cfg)) {
            for (String p : cfg.split(",")) {
                if (StringUtils.isNotBlank(p)) {
                    trusted.add(p.trim());
                }
            }
        }
        return trusted;
    }

    /**
     * The client-supplied X-Real-IP header is only honored when the direct peer
     * (getRemoteAddr) is a configured trusted proxy, and only if it is a well-formed IP literal.
     * Otherwise the TCP peer address is used.
     */
    private static String resolveClientIp(HttpServletRequest request) {
        String remoteAddr = request.getRemoteAddr();
        if (remoteAddr != null && trustedProxies().contains(remoteAddr)) {
            String header = request.getHeader("X-Real-IP");
            if (header != null) {
                header = header.trim();
                if (IP_LITERAL.matcher(header).matches()) {
                    return header;
                }
            }
        }
        return remoteAddr;
    }


}
