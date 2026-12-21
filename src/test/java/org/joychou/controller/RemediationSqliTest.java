package org.joychou.controller;

import org.apache.ibatis.builder.xml.XMLMapperBuilder;
import org.apache.ibatis.mapping.BoundSql;
import org.apache.ibatis.session.Configuration;
import org.joychou.dao.User;
import org.joychou.mapper.UserMapper;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.InputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationSqliTest {

    private static final String PAYLOAD = "joychou' or '1'='1";

    private static Configuration loadMapperConfiguration() throws Exception {
        Configuration configuration = new Configuration();
        configuration.addMapper(UserMapper.class);
        String resource = "mapper/UserMapper.xml";
        try (InputStream in = RemediationSqliTest.class.getClassLoader().getResourceAsStream(resource)) {
            new XMLMapperBuilder(in, configuration, resource, configuration.getSqlFragments()).parse();
        }
        return configuration;
    }

    private static String normalize(String sql) {
        return sql.replaceAll("\\s+", " ").trim();
    }

    @Test
    public void annotationMapperBindsUsername() throws Exception {
        Configuration configuration = loadMapperConfiguration();
        java.util.Map<String, Object> param = new java.util.HashMap<>();
        param.put("username", PAYLOAD);
        BoundSql boundSql = configuration
                .getMappedStatement("org.joychou.mapper.UserMapper.findByUserNameVuln01")
                .getBoundSql(param);
        String sql = normalize(boundSql.getSql());
        assertEquals("select * from users where username = ?", sql);
        assertFalse(sql.contains(PAYLOAD));
        assertEquals(1, boundSql.getParameterMappings().size());
    }

    @Test
    public void xmlLikeQueryBindsUsername() throws Exception {
        Configuration configuration = loadMapperConfiguration();
        BoundSql boundSql = configuration
                .getMappedStatement("org.joychou.mapper.UserMapper.findByUserNameVuln02")
                .getBoundSql(PAYLOAD);
        String sql = normalize(boundSql.getSql());
        assertFalse("payload must not be inlined into sql", sql.contains(PAYLOAD));
        assertTrue(sql.contains("like concat('%', ?, '%')"));
        assertEquals(1, boundSql.getParameterMappings().size());
    }

    @Test
    public void sortColumnAllowlist() {
        assertEquals("id", SQLI.toSortColumn("id"));
        assertEquals("username", SQLI.toSortColumn(" Username "));
        assertNull(SQLI.toSortColumn("id desc--"));
        assertNull(SQLI.toSortColumn("id,(select sleep(5))"));
        assertNull(SQLI.toSortColumn("password"));
        assertNull(SQLI.toSortColumn(null));
    }

    @Test
    public void orderByControllerRejectsMaliciousAndAcceptsLegit() {
        final List<String> received = new ArrayList<>();
        InvocationHandler handler = (proxy, method, args) -> {
            if ("findByUserNameVuln03".equals(method.getName())) {
                received.add((String) args[0]);
                return new ArrayList<User>();
            }
            return null;
        };
        UserMapper mapper = (UserMapper) Proxy.newProxyInstance(
                UserMapper.class.getClassLoader(), new Class<?>[]{UserMapper.class}, handler);
        SQLI controller = new SQLI();
        ReflectionTestUtils.setField(controller, "userMapper", mapper);

        MockHttpServletRequest admin = request("admin", "ADMIN");

        assertTrue(controller.mybatisVuln03("id desc--", admin).isEmpty());
        assertTrue(received.isEmpty());

        controller.mybatisVuln03("id", admin);
        assertEquals(1, received.size());
        assertEquals("id", received.get(0));
    }

    private static MockHttpServletRequest request(String name, String... roles) {
        final java.util.Set<String> roleSet = new java.util.HashSet<>(java.util.Arrays.asList(roles));
        MockHttpServletRequest request = new MockHttpServletRequest() {
            @Override
            public boolean isUserInRole(String role) {
                return roleSet.contains(role);
            }
        };
        request.setUserPrincipal(() -> name);
        return request;
    }

    private static SQLI controllerWithFindByUserNameVuln01(final List<String> received) {
        InvocationHandler handler = (proxy, method, args) -> {
            if ("findByUserNameVuln01".equals(method.getName())) {
                received.add((String) args[0]);
                return new ArrayList<User>();
            }
            return null;
        };
        UserMapper mapper = (UserMapper) Proxy.newProxyInstance(
                UserMapper.class.getClassLoader(), new Class<?>[]{UserMapper.class}, handler);
        SQLI controller = new SQLI();
        ReflectionTestUtils.setField(controller, "userMapper", mapper);
        return controller;
    }

    @Test
    public void usernameLookupRejectsOtherUsersAndAnonymous() {
        List<String> received = new ArrayList<>();
        SQLI controller = controllerWithFindByUserNameVuln01(received);

        try {
            controller.mybatisVuln01("admin", request("joychou", "USER"));
            fail("another user's record must not be readable");
        } catch (AccessDeniedException expected) {
            // fail closed
        }
        try {
            controller.mybatisVuln01("joychou", new MockHttpServletRequest());
            fail("anonymous access must be denied");
        } catch (AccessDeniedException expected) {
            // fail closed
        }
        assertTrue(received.isEmpty());
    }

    @Test
    public void usernameLookupAllowsSelfAndAdmin() {
        List<String> received = new ArrayList<>();
        SQLI controller = controllerWithFindByUserNameVuln01(received);

        controller.mybatisVuln01("joychou", request("joychou", "USER"));
        controller.mybatisVuln01("joychou", request("admin", "USER", "ADMIN"));
        assertEquals(2, received.size());
        assertEquals("joychou", received.get(0));
        assertEquals("joychou", received.get(1));
    }

    @Test
    public void sortListingRequiresAdmin() {
        List<String> received = new ArrayList<>();
        SQLI controller = controllerWithFindByUserNameVuln01(received);
        try {
            controller.mybatisVuln03("id", request("joychou", "USER"));
            fail("non-admin must not list all users");
        } catch (AccessDeniedException expected) {
            // fail closed
        }
    }

    @Test
    public void jdbcLookupsRejectOtherUsersBeforeTouchingDatabase() {
        SQLI controller = new SQLI();
        MockHttpServletRequest user = request("joychou", "USER");
        try {
            controller.jdbc_sqli_sec("admin", user);
            fail("must be denied");
        } catch (AccessDeniedException expected) {
            // fail closed (denied before any connection is opened)
        }
        try {
            controller.jdbc_ps_vuln("admin", user);
            fail("must be denied");
        } catch (AccessDeniedException expected) {
            // fail closed
        }
    }
}
