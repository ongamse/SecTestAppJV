package org.joychou.controller;


import org.apache.velocity.VelocityContext;
import org.joychou.util.WebUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import org.apache.velocity.app.Velocity;

import java.io.StringWriter;

@RestController
@RequestMapping("/ssti")
public class SSTI {

    private static final String FIXED_TEMPLATE =
            "Author: ${author}, Address: ${address}, Phone: ${phone}, Input: ${template}";

    /**
     * SSTI of Java velocity. The latest Velocity version still has this problem.
     * Fix method: the template text is fixed server-side; the request value is
     * only passed as an HTML-escaped context variable and never parsed as a template.
     *
     * @param template user supplied value (treated as data only)
     * @return rendered fixed template
     */
    @GetMapping("/velocity")
    public String velocity(String template) {
        Velocity.init();

        VelocityContext context = new VelocityContext();

        context.put("author", "Elliot A.");
        context.put("address", "217 E Broadway");
        context.put("phone", "555-1337");
        context.put("template", template == null ? "" : WebUtils.htmlEscape(template));

        StringWriter swOut = new StringWriter();
        Velocity.evaluate(context, swOut, "test", FIXED_TEMPLATE);
        return swOut.toString();
    }
}
