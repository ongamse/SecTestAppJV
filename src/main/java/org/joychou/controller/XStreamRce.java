package org.joychou.controller;

import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.io.StreamException;
import com.thoughtworks.xstream.io.xml.DomDriver;
import com.thoughtworks.xstream.security.NoTypePermission;
import com.thoughtworks.xstream.security.NullPermission;
import com.thoughtworks.xstream.security.PrimitiveTypePermission;
import org.joychou.dao.User;
import org.joychou.util.WebUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;


@RestController
public class XStreamRce {

    /**
     * Fix method: update xstream to 1.4.11
     * Xstream affected version: 1.4.10 or <= 1.4.6
     * Set Content-Type: application/xml
     *
     * @author JoyChou @2019-07-26
     */
    @PostMapping("/xstream")
    public String parseXml(HttpServletRequest request) throws Exception {
        String xml = WebUtils.getRequestBody(request);
        XStream xstream = secureXStream();
        xstream.fromXML(xml);
        return "xstream";
    }

    /**
     * XStream with a secure DomDriver and a type allowlist: everything is denied except
     * null, primitives/wrappers, String and the application's User bean.
     */
    static XStream secureXStream() {
        XStream xstream = new XStream(secureDomDriver());
        xstream.addPermission(NoTypePermission.NONE);
        xstream.addPermission(NullPermission.NULL);
        xstream.addPermission(PrimitiveTypePermission.PRIMITIVES);
        xstream.allowTypeHierarchy(String.class);
        xstream.allowTypes(new Class[]{User.class});
        return xstream;
    }

    /**
     * DomDriver whose DocumentBuilderFactory rejects DOCTYPE declarations and external entities (XXE).
     */
    static DomDriver secureDomDriver() {
        return new DomDriver() {
            @Override
            protected DocumentBuilderFactory createDocumentBuilderFactory() {
                DocumentBuilderFactory dbf = super.createDocumentBuilderFactory();
                try {
                    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
                    dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
                    dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
                    dbf.setXIncludeAware(false);
                } catch (ParserConfigurationException e) {
                    throw new StreamException(e);
                }
                return dbf;
            }
        };
    }

    public static void main(String[] args) {
        User user = new User();
        user.setId(0);
        user.setUsername("admin");

        XStream xstream = new XStream(new DomDriver());
        String xml = xstream.toXML(user); // Serialize
        System.out.println(xml);

        user = (User) xstream.fromXML(xml); // Deserialize
        System.out.println(user.getId() + ": " + user.getUsername());
    }
}
