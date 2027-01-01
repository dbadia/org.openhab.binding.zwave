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

import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Calendar;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.PriorityBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.openhab.binding.zwave.internal.protocol.SerialMessage.SerialMessageClass;
import org.openhab.binding.zwave.internal.protocol.ZWaveTransaction.TransactionPriority;
import org.openhab.binding.zwave.internal.protocol.serialmessage.AddNodeMessageClass;
import org.openhab.binding.zwave.internal.protocol.serialmessage.IdentifyNodeMessageClass;
import org.openhab.binding.zwave.internal.protocol.serialmessage.RequestNodeInfoMessageClass;
import org.openhab.binding.zwave.internal.protocol.transaction.ZWaveCommandClassTransactionPayload;
import org.openhab.binding.zwave.internal.protocol.transaction.ZWaveCommandClassTransactionPayloadBuilder;

public class ZWaveTransactionManagerTest {
    protected ArgumentCaptor<SerialMessage> txQueueCapture;
    protected ArgumentCaptor<SerialMessage> serialMessageComplete;
    protected ArgumentCaptor<ZWaveTransaction> transactionCompleteCapture;
    protected ZWaveController controller;

    protected ZWaveTransactionManager getTransactionManagerForTimeout() {
        // Mock the controller so we can get any events
        controller = Mockito.mock(ZWaveController.class);

        txQueueCapture = ArgumentCaptor.forClass(SerialMessage.class);
        Mockito.doNothing().when(controller).sendPacket(txQueueCapture.capture());

        serialMessageComplete = ArgumentCaptor.forClass(SerialMessage.class);
        transactionCompleteCapture = ArgumentCaptor.forClass(ZWaveTransaction.class);

        // ZWaveNode node = Mockito.mock(ZWaveNode.class);
        // ZWaveEndpoint endpoint = Mockito.mock(ZWaveEndpoint.class);

        return new ZWaveTransactionManager(controller);
    }

    protected ZWaveTransactionManager getTransactionManager() {
        ZWaveTransactionManager manager = getTransactionManagerForTimeout();

        Mockito.doNothing().when(controller).handleTransactionComplete(transactionCompleteCapture.capture(),
                serialMessageComplete.capture());

        return manager;
    }

    @Test
    public void queueTransactionForSend()
            throws NoSuchFieldException, SecurityException, IllegalArgumentException, IllegalAccessException {
        ZWaveController controller = Mockito.mock(ZWaveController.class);
        ZWaveNode node = Mockito.mock(ZWaveNode.class);
        Mockito.when(node.isAwake()).thenReturn(true);
        Mockito.when(controller.getNode(Mockito.anyInt())).thenReturn(node);
        ZWaveTransactionManager manager = new ZWaveTransactionManager(controller);

        Field holdoffDelay = manager.getClass().getDeclaredField("holdoffDelay");
        holdoffDelay.setAccessible(true);
        Calendar holdoff = Calendar.getInstance();
        holdoff.setTimeInMillis(System.currentTimeMillis() + 999999);
        holdoffDelay.set(manager, holdoff);

        Field holdoffActive = manager.getClass().getDeclaredField("holdoffActive");
        holdoffActive.setAccessible(true);
        holdoffActive.set(manager, new AtomicBoolean(true));

        ZWaveCommandClassTransactionPayload payload1 = new ZWaveCommandClassTransactionPayloadBuilder(1,
                org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass.COMMAND_CLASS_BASIC,
                1).withExpectedResponseCommand(2).withPriority(TransactionPriority.Get).build();

        manager.queueTransactionForSend(payload1);
        assertEquals(1, manager.getSendQueueLength(1));

        ZWaveCommandClassTransactionPayload payload2 = new ZWaveCommandClassTransactionPayloadBuilder(1,
                org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass.COMMAND_CLASS_BASIC,
                1).withExpectedResponseCommand(2).withPriority(TransactionPriority.Get).build();
        manager.queueTransactionForSend(payload2);
        assertEquals(1, manager.getSendQueueLength(1));

        ZWaveCommandClassTransactionPayload payload3 = new ZWaveCommandClassTransactionPayloadBuilder(2,
                org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass.COMMAND_CLASS_BASIC,
                1).withExpectedResponseCommand(2).withPriority(TransactionPriority.Get).build();
        manager.queueTransactionForSend(payload3);
        assertEquals(1, manager.getSendQueueLength(1));
        assertEquals(1, manager.getSendQueueLength(2));
    }

    @Test
    public void queueTransactionForSendMulti() throws NoSuchFieldException, SecurityException, IllegalArgumentException,
            IllegalAccessException, InterruptedException {
        ZWaveController controller = Mockito.mock(ZWaveController.class);
        ZWaveNode node = Mockito.mock(ZWaveNode.class);
        Mockito.when(node.isAwake()).thenReturn(true);
        Mockito.when(controller.getNode(Mockito.anyInt())).thenReturn(node);
        ZWaveTransactionManager manager = new ZWaveTransactionManager(controller);

        // Set holdoff to prevent messages being sent
        Field holdoffDelay = manager.getClass().getDeclaredField("holdoffDelay");
        holdoffDelay.setAccessible(true);
        Calendar holdoff = Calendar.getInstance();
        holdoff.setTimeInMillis(System.currentTimeMillis() + 999999);
        holdoffDelay.set(manager, holdoff);
        Field holdoffActive = manager.getClass().getDeclaredField("holdoffActive");
        holdoffActive.setAccessible(true);
        holdoffActive.set(manager, new AtomicBoolean(true));

        ExecutorService es = Executors.newCachedThreadPool();
        for (int i = 0; i < 18; i++) {
            es.execute(new test(manager, i));
        }
        es.shutdown();
        assertTrue(es.awaitTermination(10, TimeUnit.SECONDS));

        assertEquals(1, manager.getSendQueueLength(1));
        assertEquals(1, manager.getSendQueueLength(2));
        assertEquals(1, manager.getSendQueueLength(3));
        assertEquals(1, manager.getSendQueueLength(4));
        assertEquals(1, manager.getSendQueueLength(5));
        assertEquals(1, manager.getSendQueueLength(6));
        assertEquals(1, manager.getSendQueueLength(7));
        assertEquals(1, manager.getSendQueueLength(8));
        assertEquals(1, manager.getSendQueueLength(9));
        assertEquals(1, manager.getSendQueueLength(10));
    }

    @Test
    public void getMessageFromQueue() throws NoSuchMethodException, SecurityException, IllegalAccessException,
            IllegalArgumentException, InvocationTargetException, NoSuchFieldException {
        ZWaveController controller = Mockito.mock(ZWaveController.class);
        ZWaveNode node1 = Mockito.mock(ZWaveNode.class);
        Mockito.when(node1.isAwake()).thenReturn(true);
        Mockito.when(controller.getNode(1)).thenReturn(node1);
        Mockito.when(node1.isAwake()).thenReturn(false);
        Mockito.when(node1.isListening()).thenReturn(true);
        ZWaveNode node2 = Mockito.mock(ZWaveNode.class);
        Mockito.when(node2.isAwake()).thenReturn(true);
        Mockito.when(controller.getNode(2)).thenReturn(node2);
        Mockito.when(node2.isAwake()).thenReturn(true);
        Mockito.when(node2.isListening()).thenReturn(true);
        ZWaveTransactionManager manager = new ZWaveTransactionManager(controller);

        PriorityBlockingQueue<ZWaveTransaction> queue = new PriorityBlockingQueue<>(10,
                new ZWaveTransactionComparator());

        queue.add(new ZWaveTransaction(new ZWaveCommandClassTransactionPayloadBuilder(1,
                org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass.COMMAND_CLASS_BASIC,
                1).withPriority(TransactionPriority.Get).build()));
        queue.add(new ZWaveTransaction(new ZWaveCommandClassTransactionPayloadBuilder(1,
                org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass.COMMAND_CLASS_BASIC,
                2).withPriority(TransactionPriority.Set).build()));
        queue.add(new ZWaveTransaction(new ZWaveCommandClassTransactionPayloadBuilder(2,
                org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass.COMMAND_CLASS_BASIC,
                1).withPriority(TransactionPriority.Get).build()));
        queue.add(new ZWaveTransaction(new ZWaveCommandClassTransactionPayloadBuilder(2,
                org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass.COMMAND_CLASS_BASIC,
                2).withPriority(TransactionPriority.Set).build()));

        Method method = manager.getClass().getDeclaredMethod("getMessageFromQueue", PriorityBlockingQueue.class);
        method.setAccessible(true);

        ZWaveTransaction transaction = (ZWaveTransaction) method.invoke(manager, queue);
        assertNotNull(transaction);
        assertEquals(TransactionPriority.Set, transaction.getPriority());

        transaction = (ZWaveTransaction) method.invoke(manager, queue);
        assertNotNull(transaction);
        assertEquals(TransactionPriority.Get, transaction.getPriority());

        transaction = (ZWaveTransaction) method.invoke(manager, queue);
        assertNull(transaction);
    }

    @Test
    public void callbackZeroDoesNotBlockNextTransaction() throws Exception {
        ZWaveTransactionManager manager = getTransactionManager();

        manager.queueTransactionForSend(new AddNodeMessageClass().doRequestStop(true));
        manager.queueTransactionForSend(new IdentifyNodeMessageClass().doRequest(37));

        Mockito.verify(controller, Mockito.timeout(1000).times(2)).sendPacket(Mockito.any(SerialMessage.class));
        assertEquals(2, txQueueCapture.getAllValues().size());
        assertEquals(SerialMessageClass.AddNodeToNetwork, txQueueCapture.getAllValues().get(0).getMessageClass());
        assertEquals(0, txQueueCapture.getAllValues().get(0).getCallbackId());
        assertEquals(SerialMessageClass.IdentifyNode, txQueueCapture.getAllValues().get(1).getMessageClass());

        manager.shutdown();
    }

    @Test
    public void exclusiveNodeDefersOtherNodesUntilCleared() throws Exception {
        ZWaveTransactionManager manager = getTransactionManager();
        ZWaveNode node15 = Mockito.mock(ZWaveNode.class);
        Mockito.when(node15.isAwake()).thenReturn(true);
        Mockito.when(node15.getNodeId()).thenReturn(15);
        Mockito.when(controller.getNode(15)).thenReturn(node15);

        ZWaveNode node38 = Mockito.mock(ZWaveNode.class);
        Mockito.when(node38.isAwake()).thenReturn(true);
        Mockito.when(node38.getNodeId()).thenReturn(38);
        Mockito.when(controller.getNode(38)).thenReturn(node38);

        manager.setExclusiveNodeId(38);

        // Background RequestNodeInfo for node 15 must be deferred while node 38 has exclusive access
        manager.queueTransactionForSend(new RequestNodeInfoMessageClass().doRequest(15));
        // Secure-queue message for another node must also be deferred
        ZWaveCommandClassTransactionPayload node15Nonce = new ZWaveCommandClassTransactionPayloadBuilder(15,
                org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass.COMMAND_CLASS_SECURITY_2,
                0x02).withPriority(TransactionPriority.NonceResponse).build();
        manager.queueNonceReportForSend(node15Nonce);
        manager.kickQueue();
        Mockito.verify(controller, Mockito.after(150).never()).sendPacket(Mockito.any(SerialMessage.class));
        assertEquals(2, manager.getSendQueueLength(15));

        // Exclusive node's secure-queue message must still be sent immediately
        ZWaveCommandClassTransactionPayload node38Nonce = new ZWaveCommandClassTransactionPayloadBuilder(38,
                org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass.COMMAND_CLASS_SECURITY_2,
                0x02).withPriority(TransactionPriority.NonceResponse).build();
        manager.queueNonceReportForSend(node38Nonce);
        manager.kickQueue();
        Mockito.verify(controller, Mockito.timeout(1000).times(1)).sendPacket(Mockito.any(SerialMessage.class));
        assertEquals(SerialMessageClass.SendData, txQueueCapture.getValue().getMessageClass());
        assertEquals(38, txQueueCapture.getValue().getMessageNode());

        // Clear the in-flight node 38 transaction so we can verify releasing exclusivity resumes node 15
        Field lastTransactionField = manager.getClass().getDeclaredField("lastTransaction");
        lastTransactionField.setAccessible(true);
        lastTransactionField.set(manager, null);
        Field outstandingField = manager.getClass().getDeclaredField("outstandingTransactions");
        outstandingField.setAccessible(true);
        ((java.util.Collection<?>) outstandingField.get(manager)).clear();

        // Releasing exclusivity for another node ID must be a no-op
        manager.clearExclusiveNodeId(15);
        Mockito.verify(controller, Mockito.after(100).times(1)).sendPacket(Mockito.any(SerialMessage.class));

        // Releasing exclusivity for node 38 must immediately resume sending node 15's deferred messages
        manager.clearExclusiveNodeId(38);
        Mockito.verify(controller, Mockito.timeout(1000).times(2)).sendPacket(Mockito.any(SerialMessage.class));
        assertEquals(15, txQueueCapture.getAllValues().get(1).getMessageNode());

        manager.shutdown();
    }

    class test implements Runnable {
        ZWaveTransactionManager manager;
        int node;

        test(ZWaveTransactionManager manager, int node) {
            this.manager = manager;
            this.node = node;
        }

        @Override
        public void run() {
            ZWaveCommandClassTransactionPayload payload1 = new ZWaveCommandClassTransactionPayloadBuilder(node,
                    org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass.COMMAND_CLASS_BASIC,
                    1).withExpectedResponseCommand(2).withPriority(TransactionPriority.Get).build();

            manager.queueTransactionForSend(payload1);
        }
    }
}
