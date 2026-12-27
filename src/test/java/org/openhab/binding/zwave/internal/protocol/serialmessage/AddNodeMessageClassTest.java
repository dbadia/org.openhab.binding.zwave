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
package org.openhab.binding.zwave.internal.protocol.serialmessage;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Arrays;

import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.openhab.binding.zwave.internal.protocol.SerialMessage;
import org.openhab.binding.zwave.internal.protocol.SerialMessage.SerialMessageClass;
import org.openhab.binding.zwave.internal.protocol.ZWaveController;
import org.openhab.binding.zwave.internal.protocol.ZWaveSerialMessageException;
import org.openhab.binding.zwave.internal.protocol.ZWaveSerialPayload;
import org.openhab.binding.zwave.internal.protocol.ZWaveTransaction;

/**
 * Test cases for AddNodeMessageClass message.
 * This takes some example packets, processes them, and checks that the processing is correct.
 *
 * @author Chris Jackson
 *
 */
public class AddNodeMessageClassTest {
    @Test
    public void doRequest() {
        byte[] expectedResponseStartLocal = { 1, };
        byte[] expectedResponseStartHigh = { -127 };
        byte[] expectedResponseStartNetwork = { -63 };
        byte[] expectedResponseStop = { 5 };
        byte[] expectedResponseStopComplete = { 5 };

        ZWaveSerialPayload msg;
        AddNodeMessageClass handler = new AddNodeMessageClass();

        msg = handler.doRequestStart(false, false);
        assertEquals(msg.getSerialMessageClass(), SerialMessageClass.AddNodeToNetwork);
        assertTrue(Arrays.equals(msg.getPayloadBuffer(), expectedResponseStartLocal));
        assertTrue(msg.getSerialMessage().getCallbackId() != 0);

        msg = handler.doRequestStart(true, false);
        assertEquals(msg.getSerialMessageClass(), SerialMessageClass.AddNodeToNetwork);
        assertTrue(Arrays.equals(msg.getPayloadBuffer(), expectedResponseStartHigh));
        assertTrue(msg.getSerialMessage().getCallbackId() != 0);

        msg = handler.doRequestStart(true, true);
        assertEquals(msg.getSerialMessageClass(), SerialMessageClass.AddNodeToNetwork);
        assertTrue(Arrays.equals(msg.getPayloadBuffer(), expectedResponseStartNetwork));
        assertTrue(msg.getSerialMessage().getCallbackId() != 0);

        msg = handler.doRequestStop(false);
        assertEquals(msg.getSerialMessageClass(), SerialMessageClass.AddNodeToNetwork);
        assertTrue(Arrays.equals(msg.getPayloadBuffer(), expectedResponseStop));
        assertTrue(msg.getSerialMessage().getCallbackId() != 0);

        msg = handler.doRequestStop(true);
        assertEquals(msg.getSerialMessageClass(), SerialMessageClass.AddNodeToNetwork);
        assertTrue(Arrays.equals(msg.getPayloadBuffer(), expectedResponseStopComplete));
        assertTrue(msg.getSerialMessage().getCallbackId() == 0);
    }

    @Test
    public void doRequestSmartStartAndHomeId() {
        AddNodeMessageClass handler = new AddNodeMessageClass();

        ZWaveSerialPayload smartStart = handler.doRequestSmartStart();
        assertEquals(SerialMessageClass.AddNodeToNetwork, smartStart.getSerialMessageClass());
        assertArrayEquals(new byte[] { (byte) 0xC9 }, smartStart.getPayloadBuffer());
        assertEquals(0, smartStart.getSerialMessage().getCallbackId());

        byte[] homeId = new byte[] { (byte) 0xCD, (byte) 0xDF, (byte) 0xB9, (byte) 0x80 };
        ZWaveSerialPayload homeIdPayload = handler.doRequestStartHomeId(homeId);
        assertEquals(SerialMessageClass.AddNodeToNetwork, homeIdPayload.getSerialMessageClass());
        assertArrayEquals(new byte[] { (byte) 0xC8, (byte) 0xCD, (byte) 0xDF, (byte) 0xB9, (byte) 0x80 },
                homeIdPayload.getPayloadBuffer());
        homeIdPayload.setCallbackId(0x2A);

        SerialMessage serialMessage = homeIdPayload.getSerialMessage();
        byte[] wireBytes = serialMessage.getMessageBuffer();
        // INS12350: SOF(0x01) LEN(0x09) REQ(0x00) CMD(0x4A) MODE(0xC8) CALLBACK(0x2A) HOME_ID(4) CHK
        assertEquals(11, wireBytes.length);
        assertEquals((byte) 0x01, wireBytes[0]);
        assertEquals((byte) 0x09, wireBytes[1]);
        assertEquals((byte) 0x00, wireBytes[2]);
        assertEquals((byte) 0x4A, wireBytes[3]);
        assertEquals((byte) 0xC8, wireBytes[4]);
        assertEquals((byte) 0x2A, wireBytes[5]);
        assertEquals((byte) 0xCD, wireBytes[6]);
        assertEquals((byte) 0xDF, wireBytes[7]);
        assertEquals((byte) 0xB9, wireBytes[8]);
        assertEquals((byte) 0x80, wireBytes[9]);

        assertThrows(IllegalArgumentException.class, () -> handler.doRequestStartHomeId(new byte[] { 1, 2, 3 }));
    }

    @Test
    public void rxNodeAdd() {
        SerialMessage incomingMessage = new SerialMessage(
                new byte[] { 0x01, 0x07, 0x00, 0x4A, 0x01, 0x06, 0x11, 0x00, (byte) 0xA4 });

        System.out.println(incomingMessage);

        ZWaveSerialPayload payload = new AddNodeMessageClass().doRequestStop(false);
        payload.setCallbackId(1);
        ZWaveTransaction transaction = new ZWaveTransaction(payload);
        AddNodeMessageClass response = new AddNodeMessageClass();
        try {
            response.handleRequest(Mockito.mock(ZWaveController.class), transaction, incomingMessage);
        } catch (ZWaveSerialMessageException e) {
            e.printStackTrace();
            assertTrue(false);
        }
    }
}
