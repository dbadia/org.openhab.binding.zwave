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

package org.openhab.binding.zwave.internal.protocol.security.crypto;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.security.SecureRandom;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.openhab.binding.zwave.internal.protocol.serialmessage.GetRandomMessageClass;

public class ZWaveCryptoHardwareRngCoordinatorTest {

    @Test
    public void waitForRandomReturnsControllerBytes() throws Exception {
        ZWaveCryptoHardwareRngCoordinator coordinator = new ZWaveCryptoHardwareRngCoordinator(true);
        GetRandomMessageClass response = mock(GetRandomMessageClass.class);
        when(response.getRandomBytes()).thenReturn(new byte[] { 1, 2, 3 });
        coordinator.analyzeResponse(response);
        assertArrayEquals(new byte[] { 1, 2, 3 }, coordinator.waitForRandom(TimeUnit.SECONDS, 1));
    }

    @Test
    public void waitForRandomThrowsControllerError() throws Exception {
        ZWaveCryptoHardwareRngCoordinator coordinator = new ZWaveCryptoHardwareRngCoordinator(true);
        GetRandomMessageClass response = mock(GetRandomMessageClass.class);
        when(response.getRandomBytes()).thenThrow(new ZWaveCryptoException("controller GET_RANDOM call failed"));
        coordinator.analyzeResponse(response);
        ZWaveCryptoException e = assertThrows(ZWaveCryptoException.class,
                () -> coordinator.waitForRandom(TimeUnit.SECONDS, 1));
        assertTrue(e.getMessage().contains("controller GET_RANDOM call failed"), e.getMessage());
    }

    @Test
    public void waitForRandomTimesOut() {
        ZWaveCryptoHardwareRngCoordinator coordinator = new ZWaveCryptoHardwareRngCoordinator(true);
        ZWaveCryptoException e = assertThrows(ZWaveCryptoException.class,
                () -> coordinator.waitForRandom(TimeUnit.SECONDS, 1));
        assertTrue(e.getMessage().startsWith("Timed out"), e.getMessage());
    }

    @Test
    public void waitForRandomUnsupported() {
        ZWaveCryptoHardwareRngCoordinator coordinator = new ZWaveCryptoHardwareRngCoordinator(false);
        assertThrows(ZWaveCryptoException.class, () -> coordinator.waitForRandom(TimeUnit.SECONDS, 1));
    }

    @Test
    public void awaitFutureFailedFutureThrows() {
        CompletableFuture<String> future = new CompletableFuture<>();
        future.completeExceptionally(new ZWaveCryptoException("no entropy"));
        ZWaveCryptoException e = assertThrows(ZWaveCryptoException.class,
                () -> ZWaveCryptoOperationsFactory.awaitFuture(future, 1, "crypto initialization"));
        assertEquals("crypto initialization failed: no entropy", e.getMessage());
    }

    @Test
    public void awaitFutureInterruptedThrowsAndKeepsInterruptFlag() {
        Thread.currentThread().interrupt();
        try {
            assertThrows(ZWaveCryptoException.class,
                    () -> ZWaveCryptoOperationsFactory.awaitFuture(new CompletableFuture<>(), 10, "test"));
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    public void hardwareEntropyIsMixedIntoPrngSeed() throws Exception {
        ZWaveCryptoAesCtrDrbg impl = new ZWaveCryptoAesCtrDrbg();
        byte[] withoutHardware = new byte[16];
        impl.buildAesCounterModeDeterministicRandomNumberGenerator(fixedSource(), null, false)
                .nextBytes(withoutHardware);
        byte[] zeroHardware = new byte[16];
        impl.buildAesCounterModeDeterministicRandomNumberGenerator(fixedSource(), new byte[32], false)
                .nextBytes(zeroHardware);
        byte[] withHardware = new byte[16];
        byte[] hardware = new byte[32];
        hardware[0] = 1;
        impl.buildAesCounterModeDeterministicRandomNumberGenerator(fixedSource(), hardware, false)
                .nextBytes(withHardware);

        assertArrayEquals(withoutHardware, zeroHardware);
        assertFalse(java.util.Arrays.equals(withoutHardware, withHardware));
    }

    private static SecureRandom fixedSource() {
        return new SecureRandom() {
            private static final long serialVersionUID = 1L;

            @Override
            public void nextBytes(byte[] bytes) {
                for (int i = 0; i < bytes.length; i++) {
                    bytes[i] = (byte) i;
                }
            }
        };
    }
}
