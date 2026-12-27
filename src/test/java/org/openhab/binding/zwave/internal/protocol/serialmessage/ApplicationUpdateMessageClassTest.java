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

import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.openhab.binding.zwave.internal.protocol.SerialMessage;
import org.openhab.binding.zwave.internal.protocol.ZWaveController;
import org.openhab.binding.zwave.internal.protocol.ZWaveSerialMessageException;
import org.openhab.binding.zwave.internal.protocol.ZWaveSerialPayload;
import org.openhab.binding.zwave.internal.protocol.ZWaveTransaction;

public class ApplicationUpdateMessageClassTest {
    @Test
    public void NodeInfoRequestFailed() {
        SerialMessage incomingMessage = new SerialMessage(
                new byte[] { 0x01, 0x06, 0x00, 0x49, (byte) 0x81, 0x00, 0x00, 0x31 });

        ZWaveSerialPayload payload = new RequestNodeInfoMessageClass().doRequest(10);
        ZWaveTransaction transaction = new ZWaveTransaction(payload);
        ApplicationUpdateMessageClass appUpdate = new ApplicationUpdateMessageClass();
        try {
            appUpdate.handleRequest(null, transaction, incomingMessage);
        } catch (ZWaveSerialMessageException e) {
            // TODO Auto-generated catch block
            e.printStackTrace();
            assertTrue(false);
        }

        assertTrue(appUpdate.correlateTransactionResponse(transaction, incomingMessage));
    }

    @Test
    public void SmartStartHomeIdReceived() throws ZWaveSerialMessageException {
        // SOF(0x01) LEN(0x0D) REQ(0x00) CMD(0x49) STATUS(0x86) NODE(0x00) DLEN(0x07)
        // HOME_ID(CD DF B9 80) BASIC(0x04) GENERIC(0x10) SPECIFIC(0x01) CHK
        byte[] frame = new byte[] { 0x01, 0x0D, 0x00, 0x49, (byte) 0x86, 0x00, 0x07, (byte) 0xCD, (byte) 0xDF,
                (byte) 0xB9, (byte) 0x80, 0x04, 0x10, 0x01, 0x00 };
        byte chk = (byte) 0xFF;
        for (int i = 1; i < frame.length - 1; i++) {
            chk ^= frame[i];
        }
        frame[frame.length - 1] = chk;

        SerialMessage incomingMessage = new SerialMessage(frame);
        ZWaveController controller = Mockito.mock(ZWaveController.class);
        ApplicationUpdateMessageClass appUpdate = new ApplicationUpdateMessageClass();

        assertTrue(appUpdate.handleRequest(controller, null, incomingMessage));
        Mockito.verify(controller)
                .handleSmartStartHomeIdReceived(new byte[] { (byte) 0xCD, (byte) 0xDF, (byte) 0xB9, (byte) 0x80 });

        ZWaveSerialPayload rniPayload = new RequestNodeInfoMessageClass().doRequest(10);
        ZWaveTransaction rniTx = new ZWaveTransaction(rniPayload);
        assertFalse(appUpdate.correlateTransactionResponse(rniTx, incomingMessage));
    }
}
