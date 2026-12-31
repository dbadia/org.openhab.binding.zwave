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
package org.openhab.binding.zwave.internal.protocol.security;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator.KeyChoiceAction;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator.KeyChoiceResult;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator.State;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator.StatusSnapshot;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveS2AuthCoordinator.SubmissionResult;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;

public class ZWaveS2AuthCoordinatorTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final String DSK = "34028-23669-20938-46346-33746-07431-56634-46845";
    private static final String OTHER_DSK = "11111-22222-33333-44444-55555-00001-00002-00003";
    private static final byte[] DSK_BYTES = HEX.parseHex("84ec5c7551cab50a83d21d07dd3ab6fd");

    private static byte[] obfuscatedPublicKey(byte[] dsk) {
        byte[] key = Arrays.copyOf(dsk, 32);
        Arrays.fill(key, 16, 32, (byte) 0x5A);
        key[0] = 0;
        key[1] = 0;
        return key;
    }

    private static StatusSnapshot waitForState(ZWaveS2AuthCoordinator coordinator, State expected) throws Exception {
        long deadline = System.currentTimeMillis() + 2000;
        while (System.currentTimeMillis() < deadline) {
            StatusSnapshot status = coordinator.getStatus();
            if (status.getState() == expected) {
                return status;
            }
            Thread.sleep(10);
        }
        fail("Timed out waiting for state " + expected + ", current state=" + coordinator.getStatus().getState());
        return null;
    }

    @Test
    public void testIsUnauthenticatedAllowed() {
        assertTrue(ZWaveS2AuthCoordinator
                .isUnauthenticatedAllowed(List.of(ZWaveKeyType.S2_AUTHENTICATED, ZWaveKeyType.S2_UNAUTHENTICATED)));
        assertFalse(ZWaveS2AuthCoordinator.isUnauthenticatedAllowed(
                List.of(ZWaveKeyType.S2_ACCESS_CONTROL, ZWaveKeyType.S2_AUTHENTICATED, ZWaveKeyType.S2_UNAUTHENTICATED)));
        assertFalse(ZWaveS2AuthCoordinator.isUnauthenticatedAllowed(List.of(ZWaveKeyType.S2_ACCESS_CONTROL)));
        assertFalse(ZWaveS2AuthCoordinator.isUnauthenticatedAllowed(List.of(ZWaveKeyType.S2_AUTHENTICATED)));
        assertFalse(ZWaveS2AuthCoordinator.isUnauthenticatedAllowed(List.of()));
    }

    @Test
    public void testKeyChoiceQrSubmission() throws Exception {
        ZWaveS2AuthCoordinator coordinator = new ZWaveS2AuthCoordinator(5000);
        CompletableFuture<KeyChoiceResult> future = CompletableFuture.supplyAsync(() -> coordinator.awaitKeyChoice(12,
                List.of(ZWaveKeyType.S2_AUTHENTICATED, ZWaveKeyType.S2_UNAUTHENTICATED), true));

        StatusSnapshot status = waitForState(coordinator, State.AWAITING_KEY_CHOICE);
        assertEquals(12, status.getNodeId());
        assertTrue(status.isAllowUnauthenticated());

        // Wrong session is rejected with 409
        SubmissionResult wrongSession = coordinator.submit("wrong-id", "qr", DSK);
        assertFalse(wrongSession.isOk());
        assertEquals(409, wrongSession.getStatusCode());

        // PIN-only input is rejected for QR action
        SubmissionResult pinForQr = coordinator.submit(status.getSessionId(), "qr", "34028");
        assertFalse(pinForQr.isOk());
        assertEquals(400, pinForQr.getStatusCode());

        // Valid full DSK succeeds
        SubmissionResult ok = coordinator.submit(status.getSessionId(), "qr", DSK);
        assertTrue(ok.isOk());

        KeyChoiceResult result = future.get(2, TimeUnit.SECONDS);
        assertNotNull(result);
        assertEquals(KeyChoiceAction.AUTHENTICATE_WITH_DSK, result.getAction());
        assertNotNull(result.getDskEntry());
        assertArrayEquals(DSK_BYTES, result.getDskEntry().getDskBytes());
    }

    @Test
    public void testKeyChoiceUnauthenticatedAllowedAndBlocked() throws Exception {
        // Blocked for door lock (allowUnauthenticated = false)
        ZWaveS2AuthCoordinator lockCoordinator = new ZWaveS2AuthCoordinator(5000);
        CompletableFuture<KeyChoiceResult> lockFuture = CompletableFuture.supplyAsync(() -> lockCoordinator
                .awaitKeyChoice(15, List.of(ZWaveKeyType.S2_ACCESS_CONTROL, ZWaveKeyType.S2_UNAUTHENTICATED), false));

        StatusSnapshot lockStatus = waitForState(lockCoordinator, State.AWAITING_KEY_CHOICE);
        assertFalse(lockStatus.isAllowUnauthenticated());

        SubmissionResult denied = lockCoordinator.submit(lockStatus.getSessionId(), "unauthenticated", "");
        assertFalse(denied.isOk());
        assertEquals(400, denied.getStatusCode());

        // Cancel to finish lockFuture cleanly
        assertTrue(lockCoordinator.submit(lockStatus.getSessionId(), "cancel", "").isOk());
        assertEquals(KeyChoiceAction.CANCEL, lockFuture.get(2, TimeUnit.SECONDS).getAction());

        // Allowed for non-lock device
        ZWaveS2AuthCoordinator switchCoordinator = new ZWaveS2AuthCoordinator(5000);
        CompletableFuture<KeyChoiceResult> switchFuture = CompletableFuture.supplyAsync(() -> switchCoordinator
                .awaitKeyChoice(16, List.of(ZWaveKeyType.S2_AUTHENTICATED, ZWaveKeyType.S2_UNAUTHENTICATED), true));

        StatusSnapshot switchStatus = waitForState(switchCoordinator, State.AWAITING_KEY_CHOICE);
        SubmissionResult allowed = switchCoordinator.submit(switchStatus.getSessionId(), "unauthenticated", "");
        assertTrue(allowed.isOk());
        assertEquals(KeyChoiceAction.PAIR_UNAUTHENTICATED, switchFuture.get(2, TimeUnit.SECONDS).getAction());
    }

    @Test
    public void testStep8PinVerificationAndMismatchRetry() throws Exception {
        ZWaveS2AuthCoordinator coordinator = new ZWaveS2AuthCoordinator(5000);
        byte[] pubKey = obfuscatedPublicKey(DSK_BYTES);
        CompletableFuture<ZWaveS2DskFile.Entry> future = CompletableFuture
                .supplyAsync(() -> coordinator.awaitPinOrDsk(20, pubKey));

        StatusSnapshot status = waitForState(coordinator, State.AWAITING_PIN);
        assertEquals("xxxxx-23669-20938-46346-33746-07431-56634-46845", status.getPartialDsk());

        // Mismatched full DSK is rejected with 400 and keeps prompt open
        SubmissionResult mismatch = coordinator.submit(status.getSessionId(), "qr", OTHER_DSK);
        assertFalse(mismatch.isOk());
        assertEquals(400, mismatch.getStatusCode());
        assertEquals(State.AWAITING_PIN, coordinator.getStatus().getState());

        // Invalid PIN (> 65535) is rejected with 400
        SubmissionResult badPin = coordinator.submit(status.getSessionId(), "pin", "99999");
        assertFalse(badPin.isOk());
        assertEquals(400, badPin.getStatusCode());

        // Valid 5-digit PIN succeeds
        SubmissionResult ok = coordinator.submit(status.getSessionId(), "pin", "34028");
        assertTrue(ok.isOk());

        ZWaveS2DskFile.Entry entry = future.get(2, TimeUnit.SECONDS);
        assertNotNull(entry);
        assertTrue(entry.isPinOnly());
        assertArrayEquals(HEX.parseHex("84ec"), entry.getPinBytes());
    }

    @Test
    public void testKeyChoiceTimeout() {
        ZWaveS2AuthCoordinator coordinator = new ZWaveS2AuthCoordinator(50);
        KeyChoiceResult result = coordinator.awaitKeyChoice(25, List.of(ZWaveKeyType.S2_AUTHENTICATED), false);
        assertNull(result);
        assertEquals(State.FAILED, coordinator.getStatus().getState());
    }
}
