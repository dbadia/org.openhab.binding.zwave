/*
 * Copyright (c) 2010-2025 Contributors to the openHAB project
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
package org.openhab.binding.zwave.internal.protocol;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;
import org.openhab.binding.zwave.internal.protocol.SerialMessage.SerialMessageClass;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2DskFile;

public class ZWaveSmartStartTest {
    private static final String QR = "900134170003456830452308791501671993547488559311424600100409701792022000789174791233712803";

    @TempDir
    Path tempDir;

    /**
     * Subclass of {@link ZWaveController} that captures enqueued transactions without touching serial I/O.
     */
    private static class RecordingController extends ZWaveController {
        final List<ZWaveMessagePayloadTransaction> enqueued = new ArrayList<>();

        RecordingController() {
            super(Mockito.mock(ZWaveIoHandler.class), Map.of(), null);
        }

        @Override
        public void enqueue(ZWaveMessagePayloadTransaction transaction) {
            enqueued.add(transaction);
        }
    }

    private static SerialMessage buildGetVersionResponse(String version) {
        byte[] verBytes = version.getBytes(StandardCharsets.US_ASCII);
        byte[] frame = new byte[5 + verBytes.length + 2 + 1];
        frame[0] = 0x01;
        frame[1] = (byte) (frame.length - 2);
        frame[2] = 0x01; // Response
        frame[3] = (byte) SerialMessageClass.GetVersion.getKey();
        System.arraycopy(verBytes, 0, frame, 4, verBytes.length);
        frame[4 + verBytes.length] = 0x00; // null terminator
        frame[4 + verBytes.length + 1] = 0x01; // library type
        byte chk = (byte) 0xFF;
        for (int i = 1; i < frame.length - 1; i++) {
            chk ^= frame[i];
        }
        frame[frame.length - 1] = chk;
        return new SerialMessage(frame);
    }

    private static SerialMessage buildCapabilitiesResponseWithAddNode() {
        // 8 header bytes + 32 capability mask bytes = 40 payload bytes
        byte[] payload = new byte[40];
        payload[0] = 1; // API version major
        payload[1] = 2; // API version minor
        // AddNodeToNetwork is key 0x4A (74): bit (74-1) = 73 -> byte 8 + 73/8 = 17, bit 73%8 = 1
        int bitIndex = SerialMessageClass.AddNodeToNetwork.getKey() - 1;
        payload[8 + (bitIndex / 8)] |= (byte) (1 << (bitIndex % 8));

        byte[] frame = new byte[4 + payload.length + 1];
        frame[0] = 0x01;
        frame[1] = (byte) (frame.length - 2);
        frame[2] = 0x01; // Response
        frame[3] = (byte) SerialMessageClass.SerialApiGetCapabilities.getKey();
        System.arraycopy(payload, 0, frame, 4, payload.length);
        byte chk = (byte) 0xFF;
        for (int i = 1; i < frame.length - 1; i++) {
            chk ^= frame[i];
        }
        frame[frame.length - 1] = chk;
        return new SerialMessage(frame);
    }

    @Test
    public void testVersionSupportCheck() {
        assertFalse(ZWaveController.isSmartStartSupportedVersion(null));
        assertFalse(ZWaveController.isSmartStartSupportedVersion("Unknown"));
        assertFalse(ZWaveController.isSmartStartSupportedVersion("Z-Wave 3.95"));
        assertFalse(ZWaveController.isSmartStartSupportedVersion("Z-Wave 4.54"));
        assertFalse(ZWaveController.isSmartStartSupportedVersion("Z-Wave 6.00"));
        assertTrue(ZWaveController.isSmartStartSupportedVersion("Z-Wave 6.01"));
        assertTrue(ZWaveController.isSmartStartSupportedVersion("Z-Wave 6.07"));
        assertTrue(ZWaveController.isSmartStartSupportedVersion("Z-Wave 7.18"));
    }

    @Test
    public void testSmartStartSkippedOnUnsupportedController() {
        RecordingController controller = new RecordingController();
        ZWaveTransaction tx = Mockito.mock(ZWaveTransaction.class);
        try {
            controller.handleIncomingMessage(tx, buildGetVersionResponse("Z-Wave 4.54"));
            controller.handleIncomingMessage(tx, buildCapabilitiesResponseWithAddNode());
            controller.enqueued.clear();

            assertFalse(controller.isSmartStartSupported());
            controller.startSmartStartListen();
            assertFalse(controller.isSmartStartListening());
            assertTrue(controller.enqueued.isEmpty());
        } finally {
            controller.shutdown();
        }
    }

    @Test
    public void testSmartStartListenPauseAndResumeAroundManualInclusionAndExclusion() {
        RecordingController controller = new RecordingController();
        ZWaveTransaction tx = Mockito.mock(ZWaveTransaction.class);
        try {
            controller.handleIncomingMessage(tx, buildGetVersionResponse("Z-Wave 6.07"));
            controller.handleIncomingMessage(tx, buildCapabilitiesResponseWithAddNode());
            controller.enqueued.clear();

            assertTrue(controller.isSmartStartSupported());
            controller.startSmartStartListen();
            assertTrue(controller.isSmartStartListening());
            assertEquals(1, controller.enqueued.size());
            assertArrayEquals(new byte[] { (byte) 0xC9 }, controller.enqueued.get(0).getPayloadBuffer());

            // Manual inclusion stops SmartStart listen first, then sends AddNode
            controller.enqueued.clear();
            controller.requestAddNodesStart(2);
            assertFalse(controller.isSmartStartListening());
            assertEquals(2, controller.enqueued.size());
            assertArrayEquals(new byte[] { 0x05 }, controller.enqueued.get(0).getPayloadBuffer());
            assertEquals(0, controller.enqueued.get(0).getSerialMessage().getCallbackId());
            assertEquals(SerialMessageClass.AddNodeToNetwork, controller.enqueued.get(1).getSerialMessageClass());

            // Completing inclusion re-enables SmartStart listen
            controller.enqueued.clear();
            controller.includeDone();
            assertTrue(controller.isSmartStartListening());
            assertEquals(1, controller.enqueued.size());
            assertArrayEquals(new byte[] { (byte) 0xC9 }, controller.enqueued.get(0).getPayloadBuffer());

            // Manual exclusion stops SmartStart listen first, then sends RemoveNode
            controller.enqueued.clear();
            controller.requestRemoveNodesStart();
            assertFalse(controller.isSmartStartListening());
            assertEquals(2, controller.enqueued.size());
            assertArrayEquals(new byte[] { 0x05 }, controller.enqueued.get(0).getPayloadBuffer());
            assertEquals(SerialMessageClass.RemoveNodeFromNetwork, controller.enqueued.get(1).getSerialMessageClass());

            // Completing exclusion re-enables SmartStart listen
            controller.enqueued.clear();
            controller.includeDone();
            assertTrue(controller.isSmartStartListening());
            assertEquals(1, controller.enqueued.size());
            assertArrayEquals(new byte[] { (byte) 0xC9 }, controller.enqueued.get(0).getPayloadBuffer());
        } finally {
            controller.shutdown();
        }
    }

    @Test
    public void testHandleSmartStartHomeIdMatchesAndStartsInclusion() throws Exception {
        Path dskPath = tempDir.resolve(ZWaveS2DskFile.FILE_NAME);
        Files.write(dskPath, List.of(QR), StandardCharsets.UTF_8);
        ZWaveS2DskFile.Entry qrEntry = ZWaveS2DskFile.parseEntry(QR);
        byte[] homeId = qrEntry.getNwiHomeId();

        RecordingController controller = new RecordingController();
        ZWaveTransaction tx = Mockito.mock(ZWaveTransaction.class);
        try {
            controller.setS2DskFile(new ZWaveS2DskFile(dskPath));
            controller.handleIncomingMessage(tx, buildGetVersionResponse("Z-Wave 6.07"));
            controller.handleIncomingMessage(tx, buildCapabilitiesResponseWithAddNode());
            controller.enqueued.clear();
            controller.startSmartStartListen();
            controller.enqueued.clear();

            // Unmatched Home ID is ignored and listen mode stays active
            controller.handleSmartStartHomeIdReceived(new byte[] { (byte) 0xC0, 0x00, 0x00, 0x00 });
            assertTrue(controller.isSmartStartListening());
            assertTrue(controller.enqueued.isEmpty());

            // Matched Home ID stops listen mode and starts ADD_NODE_HOME_ID inclusion
            controller.handleSmartStartHomeIdReceived(homeId);
            assertFalse(controller.isSmartStartListening());
            assertEquals(2, controller.enqueued.size());
            assertArrayEquals(new byte[] { 0x05 }, controller.enqueued.get(0).getPayloadBuffer());
            assertArrayEquals(new byte[] { (byte) 0xC8, homeId[0], homeId[1], homeId[2], homeId[3] },
                    controller.enqueued.get(1).getPayloadBuffer());
        } finally {
            controller.shutdown();
        }
    }
}
