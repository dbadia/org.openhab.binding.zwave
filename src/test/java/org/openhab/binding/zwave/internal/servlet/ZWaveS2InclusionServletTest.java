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

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator.KeyChoiceAction;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator.KeyChoiceResult;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator.State;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class ZWaveS2InclusionServletTest {

    @Test
    public void testGetRootServesHtmlPage() throws Exception {
        ZWaveS2AuthCoordinator coordinator = new ZWaveS2AuthCoordinator(5000);
        ZWaveS2InclusionServlet servlet = new ZWaveS2InclusionServlet(coordinator);

        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        when(request.getPathInfo()).thenReturn(null);

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ServletOutputStream out = new ServletOutputStream() {
            @Override
            public boolean isReady() {
                return true;
            }

            @Override
            public void setWriteListener(WriteListener writeListener) {
            }

            @Override
            public void write(int b) {
                baos.write(b);
            }
        };
        when(response.getOutputStream()).thenReturn(out);

        servlet.doGet(request, response);

        verify(response).setStatus(HttpServletResponse.SC_OK);
        verify(response).setContentType("text/html; charset=UTF-8");
        String html = baos.toString(StandardCharsets.UTF_8);
        assertTrue(html.contains("Z-Wave S2 Inclusion"));
        assertTrue(html.contains("Scan QR Code"));
        assertTrue(html.contains("Type 5-Digit Code"));
        assertTrue(html.contains("Pair without authentication"));
    }

    @Test
    public void testStatusAndJsonSubmitFlow() throws Exception {
        ZWaveS2AuthCoordinator coordinator = new ZWaveS2AuthCoordinator(5000);
        ZWaveS2InclusionServlet servlet = new ZWaveS2InclusionServlet(coordinator);

        CompletableFuture<KeyChoiceResult> future = CompletableFuture.supplyAsync(() -> coordinator.awaitKeyChoice(7,
                List.of(ZWaveKeyType.S2_AUTHENTICATED, ZWaveKeyType.S2_UNAUTHENTICATED), true));

        long deadline = System.currentTimeMillis() + 2000;
        while (coordinator.getStatus().getState() != State.AWAITING_KEY_CHOICE
                && System.currentTimeMillis() < deadline) {
            Thread.sleep(10);
        }

        // GET /status
        HttpServletRequest statusReq = mock(HttpServletRequest.class);
        HttpServletResponse statusResp = mock(HttpServletResponse.class);
        when(statusReq.getPathInfo()).thenReturn("/status");
        StringWriter statusBody = new StringWriter();
        when(statusResp.getWriter()).thenReturn(new PrintWriter(statusBody));

        servlet.doGet(statusReq, statusResp);

        JsonObject statusJson = JsonParser.parseString(statusBody.toString()).getAsJsonObject();
        assertEquals("AWAITING_KEY_CHOICE", statusJson.get("state").getAsString());
        assertEquals(7, statusJson.get("nodeId").getAsInt());
        assertTrue(statusJson.get("allowUnauthenticated").getAsBoolean());
        String sessionId = statusJson.get("sessionId").getAsString();

        // POST /submit (JSON)
        HttpServletRequest submitReq = mock(HttpServletRequest.class);
        HttpServletResponse submitResp = mock(HttpServletResponse.class);
        when(submitReq.getPathInfo()).thenReturn("/submit");
        when(submitReq.getContentType()).thenReturn("application/json");
        when(submitReq.getReader()).thenReturn(new BufferedReader(
                new StringReader("{\"sessionId\":\"" + sessionId + "\",\"action\":\"unauthenticated\"}")));
        StringWriter submitBody = new StringWriter();
        when(submitResp.getWriter()).thenReturn(new PrintWriter(submitBody));

        servlet.doPost(submitReq, submitResp);

        verify(submitResp).setStatus(HttpServletResponse.SC_OK);
        JsonObject submitJson = JsonParser.parseString(submitBody.toString()).getAsJsonObject();
        assertTrue(submitJson.get("ok").getAsBoolean());

        KeyChoiceResult result = future.get(2, TimeUnit.SECONDS);
        assertEquals(KeyChoiceAction.PAIR_UNAUTHENTICATED, result.getAction());
    }
}
