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
import static org.mockito.Mockito.*;

import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveAssociationCommandClass;
import org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveMultiAssociationCommandClass;
import org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveMultiInstanceCommandClass;
import org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveSecurity2CommandClass;
import org.openhab.binding.zwave.internal.protocol.security.crypto.CryptoInitTestHelper;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.openhab.binding.zwave.internal.protocol.transaction.ZWaveCommandClassTransactionPayload;
import org.openhab.binding.zwave.internal.protocol.transaction.ZWaveCommandClassTransactionPayloadBuilder;

/**
 * Test for {@link ZWaveNode}
 *
 * @author Chris Jackson - Initial contribution
 *
 */
public class ZWaveNodeTest {
    @Test
    public void setAssociation() {
        ZWaveController controller = null;
        ZWaveEndpoint endpoint = null;
        ZWaveNode node = new ZWaveNode(1, 2, controller);
        node.addCommandClass(new ZWaveAssociationCommandClass(node, controller, endpoint));
        node.addCommandClass(new ZWaveMultiAssociationCommandClass(node, controller, endpoint));

        ZWaveCommandClassTransactionPayload msg;
        byte[] expectedResponse;

        // Setting device endpoint null and receive endpoint 0 should use single instance when only 1 endpoint in the
        // node
        expectedResponse = new byte[] { -123, 1, 0, 5 };
        msg = node.setAssociation(0, new ZWaveAssociation(5, 0));
        assertTrue(Arrays.equals(msg.getPayloadBuffer(), expectedResponse));

        // Setting device endpoint null and receive endpoint 0 should use single instance when only 1 endpoint in the
        // node
        expectedResponse = new byte[] { -123, 1, 0, 5 };
        msg = node.setAssociation(0, new ZWaveAssociation(5, 1));
        byte[] a = msg.getPayloadBuffer();
        assertTrue(Arrays.equals(msg.getPayloadBuffer(), expectedResponse));

        // Setting device endpoint null and receive endpoint 0 should use multi instance when more than 1 endpoint
        expectedResponse = new byte[] { -114, 1, 0, 5 };
        node.addEndpoint(1);
        msg = node.setAssociation(0, new ZWaveAssociation(5, 0));
        assertTrue(Arrays.equals(msg.getPayloadBuffer(), expectedResponse));

        // Setting device endpoint null and receive endpoint 1 should use multi instance
        expectedResponse = new byte[] { -114, 1, 0, 0, 5, 1 };
        msg = node.setAssociation(0, new ZWaveAssociation(5, 1));
        assertTrue(Arrays.equals(msg.getPayloadBuffer(), expectedResponse));

        // Setting device endpoint null and receive endpoint 0 should use single instance
        expectedResponse = new byte[] { -114, 1, 0, 5 };
        msg = node.setAssociation(0, new ZWaveAssociation(5));
        byte[] x = msg.getPayloadBuffer();
        assertTrue(Arrays.equals(msg.getPayloadBuffer(), expectedResponse));
    }

    private List<ZWaveCommandClassPayload> processCommand(byte[] data) {
        ZWaveCommandClassPayload payload = new ZWaveCommandClassPayload(data);

        ZWaveController controller = null;
        ZWaveEndpoint endpoint = null;
        ZWaveNode node = new ZWaveNode(1, 2, controller);
        node.addCommandClass(new ZWaveMultiInstanceCommandClass(node, controller, endpoint));

        return node.processCommand(payload);
    }

    @Test
    public void testMultiChannelShortFrame() {
        List<ZWaveCommandClassPayload> response = processCommand(new byte[] { 0x60, 0x0D, 0x01 });

        assertNull(response);
    }

    private boolean requiresSecurity(ZWaveNode node, int... payload) {
        byte[] bytes = new byte[payload.length];
        for (int i = 0; i < payload.length; i++) {
            bytes[i] = (byte) payload[i];
        }
        ZWaveCommandClassTransactionPayload transaction = new ZWaveCommandClassTransactionPayloadBuilder(
                node.getNodeId(), bytes).build();
        return node.encapsulate(transaction, 0).getRequiresSecurity();
    }

    @Test
    public void testS2IncludedNodeEncryptsAllCommands() {
        CryptoInitTestHelper.initCryptoForTesting();
        ZWaveNode node = new ZWaveNode(1, 2, null);
        ZWaveSecurity2CommandClass security2 = new ZWaveSecurity2CommandClass(node, null, null);
        node.addCommandClass(security2);

        // S2 supported but not bootstrapped
        assertFalse(requiresSecurity(node, 0x72, 0x04));
        assertNull(node.getSecurityEncapsulationCommandClass());

        security2.buildKeysToSendList(List.of(ZWaveKeyType.S2_UNAUTHENTICATED));
        assertSame(security2, node.getSecurityEncapsulationCommandClass());
        assertTrue(requiresSecurity(node, 0x72, 0x04));
        assertTrue(requiresSecurity(node, 0x9F, 0x0D));
        assertFalse(requiresSecurity(node, 0x9F, 0x01, 0x05));
        assertFalse(requiresSecurity(node, 0x00, 0x00));
    }

    @Test
    public void testSupervisionGetIsDecapsulatedAndReported() {
        ZWaveController controller = mock(ZWaveController.class);
        ZWaveNode node = new ZWaveNode(1, 2, controller);

        // SUPERVISION_GET session 5 (status updates requested) containing DOOR_LOCK_REPORT secured
        List<ZWaveCommandClassPayload> response = node.processCommand(new ZWaveCommandClassPayload(new byte[] { 0x6C,
                0x01, (byte) 0x85, 0x07, 0x62, 0x03, (byte) 0xFF, 0x00, 0x00, (byte) 0xFE, (byte) 0xFE }));

        assertNotNull(response);
        assertEquals(1, response.size());
        assertArrayEquals(new byte[] { 0x62, 0x03, (byte) 0xFF, 0x00, 0x00, (byte) 0xFE, (byte) 0xFE },
                response.get(0).getPayloadBuffer());

        ArgumentCaptor<ZWaveCommandClassTransactionPayload> report = ArgumentCaptor
                .forClass(ZWaveCommandClassTransactionPayload.class);
        verify(controller).sendData(report.capture());
        assertArrayEquals(new byte[] { 0x6C, 0x02, 0x05, (byte) 0xFF, 0x00 }, report.getValue().getPayloadBuffer());
    }

    @Test
    public void testSupervisionGetTruncated() {
        ZWaveController controller = mock(ZWaveController.class);
        ZWaveNode node = new ZWaveNode(1, 2, controller);

        assertNull(
                node.processCommand(new ZWaveCommandClassPayload(new byte[] { 0x6C, 0x01, 0x05, 0x07, 0x62, 0x03 })));
        verify(controller, never()).sendData(any());
    }
}
