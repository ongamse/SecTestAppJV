package org.joychou.controller;

import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.access.AccessDeniedException;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RemediationSqliIdorTest {

    private static MockHttpServletRequest requestFor(String user, String... roles) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        if (user != null) {
            request.setUserPrincipal(() -> user);
            for (String role : roles) {
                request.addUserRole(role);
            }
        }
        return request;
    }

    @Test(expected = AccessDeniedException.class)
    public void otherUsersRowIsRejected() {
        new SQLI().jdbc_sqli_sec("admin", requestFor("joychou", "USER"));
    }

    @Test(expected = AccessDeniedException.class)
    public void anonymousCallerIsRejected() {
        new SQLI().jdbc_sqli_sec("joychou", requestFor(null));
    }

    @Test(expected = AccessDeniedException.class)
    public void nonAdminCannotListAllUsers() {
        new SQLI().mybatisVuln03("id", requestFor("joychou", "USER"));
    }

    @Test(expected = AccessDeniedException.class)
    public void otherUsersRowViaMybatisIsRejected() {
        new SQLI().mybatisVuln02("admin", requestFor("joychou", "USER"));
    }

    @Test
    public void ownerAndAdminAreAllowed() {
        assertTrue(SQLI.isOwnerOrAdmin(requestFor("joychou", "USER"), "joychou"));
        assertTrue(SQLI.isOwnerOrAdmin(requestFor("admin", "USER", "ADMIN"), "joychou"));
    }

    @Test
    public void nonOwnerIsDenied() {
        assertFalse(SQLI.isOwnerOrAdmin(requestFor("joychou", "USER"), "admin"));
        assertFalse(SQLI.isOwnerOrAdmin(requestFor("joychou", "USER"), null));
        assertFalse(SQLI.isOwnerOrAdmin(requestFor(null), "joychou"));
    }
}
