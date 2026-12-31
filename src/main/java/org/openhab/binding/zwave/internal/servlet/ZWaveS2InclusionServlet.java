/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.binding.zwave.internal.servlet;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator.StatusSnapshot;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator.SubmissionResult;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.servlet.whiteboard.HttpWhiteboardConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;

import jakarta.servlet.Servlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * OSGi HTTP Whiteboard servlet serving the interactive Z-Wave S2 inclusion authentication page at {@code /zwave/s2}.
 * <p>
 * This servlet strictly listens for active S2 inclusions started from openHAB Main UI's Scan button; it does not start
 * or trigger controller inclusion itself.
 */
@Component(service = { Servlet.class, ZWaveS2InclusionServlet.class }, property = {
        HttpWhiteboardConstants.HTTP_WHITEBOARD_SERVLET_PATTERN + "=" + ZWaveS2InclusionServlet.SERVLET_PATH,
        HttpWhiteboardConstants.HTTP_WHITEBOARD_SERVLET_PATTERN + "=" + ZWaveS2InclusionServlet.SERVLET_PATH + "/*",
        HttpWhiteboardConstants.HTTP_WHITEBOARD_SERVLET_NAME + "=zwave-s2-inclusion" })
public class ZWaveS2InclusionServlet extends HttpServlet {
    public static final String SERVLET_PATH = "/zwave/s2";
    private static final String HTML_RESOURCE_PATH = "/web/s2-inclusion.html";
    private static final long serialVersionUID = 1L;

    private final Logger logger = LoggerFactory.getLogger(ZWaveS2InclusionServlet.class);
    private final Gson gson = new Gson();
    private final ZWaveS2AuthCoordinator coordinator;

    @Activate
    public ZWaveS2InclusionServlet(@Reference ZWaveS2AuthCoordinator coordinator) {
        this.coordinator = coordinator;
    }

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (request == null || response == null) {
            return;
        }
        String pathInfo = request.getPathInfo();
        if (pathInfo == null || pathInfo.isEmpty() || "/".equals(pathInfo)) {
            serveHtml(response);
        } else if ("/status".equals(pathInfo)) {
            serveStatus(response);
        } else {
            response.sendError(HttpServletResponse.SC_NOT_FOUND);
        }
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (request == null || response == null) {
            return;
        }
        String pathInfo = request.getPathInfo();
        if ("/submit".equals(pathInfo) == false) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }

        String sessionId = null;
        String action = null;
        String input = null;

        String contentType = request.getContentType();
        if (contentType != null && contentType.toLowerCase().startsWith("application/json")) {
            try {
                JsonObject json = gson.fromJson(request.getReader(), JsonObject.class);
                if (json != null) {
                    sessionId = getJsonString(json, "sessionId");
                    action = getJsonString(json, "action");
                    input = getJsonString(json, "input");
                }
            } catch (JsonParseException e) {
                writeJson(response, HttpServletResponse.SC_BAD_REQUEST,
                        Map.of("ok", Boolean.FALSE, "error", "Invalid JSON payload"));
                return;
            }
        } else {
            sessionId = request.getParameter("sessionId");
            action = request.getParameter("action");
            input = request.getParameter("input");
        }

        SubmissionResult result = coordinator.submit(sessionId, action, input);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", result.isOk());
        if (result.getMessage() != null) {
            body.put("message", result.getMessage());
        }
        if (result.getError() != null) {
            body.put("error", result.getError());
        }
        writeJson(response, result.getStatusCode(), body);
    }

    private void serveHtml(HttpServletResponse response) throws IOException {
        try (InputStream in = getClass().getResourceAsStream(HTML_RESOURCE_PATH)) {
            if (in == null) {
                logger.error("Missing S2 inclusion UI resource {}", HTML_RESOURCE_PATH);
                response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "S2 inclusion UI resource not found");
                return;
            }
            byte[] content = in.readAllBytes();
            response.setStatus(HttpServletResponse.SC_OK);
            response.setContentType("text/html; charset=UTF-8");
            response.setHeader("Cache-Control", "no-store");
            response.getOutputStream().write(content);
        }
    }

    private void serveStatus(HttpServletResponse response) throws IOException {
        StatusSnapshot snapshot = coordinator.getStatus();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("state", snapshot.getState().name());
        body.put("sessionId", snapshot.getSessionId());
        body.put("nodeId", snapshot.getNodeId());
        body.put("requestedKeys", snapshot.getRequestedKeys());
        body.put("allowUnauthenticated", snapshot.isAllowUnauthenticated());
        body.put("partialDsk", snapshot.getPartialDsk());
        body.put("remainingSeconds", snapshot.getRemainingSeconds());
        body.put("message", snapshot.getMessage());
        writeJson(response, HttpServletResponse.SC_OK, body);
    }

    private void writeJson(HttpServletResponse response, int statusCode, Map<String, Object> payload)
            throws IOException {
        response.setStatus(statusCode);
        response.setContentType("application/json; charset=UTF-8");
        response.setHeader("Cache-Control", "no-store");
        try (PrintWriter writer = response.getWriter()) {
            writer.write(gson.toJson(payload));
        }
    }

    private static String getJsonString(JsonObject obj, String key) {
        if (obj.has(key) && obj.get(key).isJsonNull() == false) {
            return obj.get(key).getAsString();
        }
        return null;
    }
}
