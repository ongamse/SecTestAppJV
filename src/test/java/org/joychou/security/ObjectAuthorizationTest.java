package org.joychou.security;

import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.access.AccessDeniedException;

import java.security.Principal;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class ObjectAuthorizationTest {

    private static MockHttpServletRequest requestFor(String username, String... roles) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        if (username != null) {
            final String name = username;
            request.setUserPrincipal(new Principal() {
                @Override
                public String getName() {
                    return name;
                }
            });
        }
        for (String role : roles) {
            request.addUserRole(role);
        }
        return request;
    }

    @Test
    public void ownerCanAccessOwnRecord() {
        assertTrue(SecurityUtil.isOwnerOrAdmin(requestFor("joychou", "USER"), "joychou"));
    }

    @Test
    public void otherUserIsDenied() {
        assertFalse(SecurityUtil.isOwnerOrAdmin(requestFor("joychou", "USER"), "admin"));
    }

    @Test
    public void adminCanAccessAnyRecord() {
        assertTrue(SecurityUtil.isOwnerOrAdmin(requestFor("admin", "USER", "ADMIN"), "joychou"));
    }

    @Test
    public void anonymousOrMissingOwnerFailsClosed() {
        assertFalse(SecurityUtil.isOwnerOrAdmin(requestFor(null), "joychou"));
        assertFalse(SecurityUtil.isOwnerOrAdmin(requestFor("joychou", "USER"), null));
        assertFalse(SecurityUtil.isOwnerOrAdmin(null, "joychou"));
    }

    @Test(expected = AccessDeniedException.class)
    public void requireThrowsForNonOwner() {
        SecurityUtil.requireOwnerOrAdmin(requestFor("joychou", "USER"), "admin");
    }
}
