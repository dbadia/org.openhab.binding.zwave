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
package org.openhab.binding.zwave.internal.protocol.commandclass;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.openhab.binding.zwave.internal.protocol.event.ZWaveCommandClassValueEvent;
import org.openhab.binding.zwave.internal.protocol.event.ZWaveEvent;

/**
 * Test cases for {@link ZWaveDoorLockCommandClass}.
 */
public class ZWaveDoorLockCommandClassTest extends ZWaveCommandClassTest {

    @Test
    public void doorLockReportWhileMovingDoesNotReportLockState() {
        // current mode secured, target mode unsecured, duration unknown
        byte[] packetData = { 0x01, 0x0F, 0x00, 0x04, 0x00, 0x1E, 0x09, 0x62, 0x03, (byte) 0xFF, 0x01, 0x00,
                (byte) 0xFE, (byte) 0xFE, 0x00, (byte) 0xFE, (byte) 0x82 };

        List<ZWaveEvent> events = processCommandClassMessage(packetData, 4);

        assertEquals(1, events.size());
        assertEquals(ZWaveDoorLockCommandClass.Type.DOOR_CONDITION,
                ((ZWaveCommandClassValueEvent) events.get(0)).getType());
    }

    @Test
    public void doorLockReportAtTargetReportsLockState() {
        byte[] packetData = { 0x01, 0x0F, 0x00, 0x04, 0x00, 0x1E, 0x09, 0x62, 0x03, (byte) 0xFF, 0x01, 0x00,
                (byte) 0xFE, (byte) 0xFE, (byte) 0xFF, 0x00, (byte) 0x83 };

        List<ZWaveEvent> events = processCommandClassMessage(packetData, 4);

        assertEquals(2, events.size());
        ZWaveCommandClassValueEvent lockState = (ZWaveCommandClassValueEvent) events.get(0);
        assertEquals(ZWaveDoorLockCommandClass.Type.DOOR_LOCK_STATE, lockState.getType());
        assertEquals(0xFF, lockState.getValue());
    }

    @Test
    public void doorLockReportV1ReportsLockState() {
        byte[] packetData = { 0x01, 0x0D, 0x00, 0x04, 0x00, 0x1E, 0x07, 0x62, 0x03, 0x00, 0x01, 0x02, (byte) 0xFE,
                (byte) 0xFE, 0x00 };
        packetData[packetData.length - 1] = checksum(packetData);

        List<ZWaveEvent> events = processCommandClassMessage(packetData, 1);

        assertEquals(2, events.size());
        assertEquals(0, ((ZWaveCommandClassValueEvent) events.get(0)).getValue());
    }

    private static byte checksum(byte[] packetData) {
        int checksum = 0xFF;
        for (int i = 1; i < packetData.length - 1; i++) {
            checksum ^= packetData[i];
        }
        return (byte) checksum;
    }
}
