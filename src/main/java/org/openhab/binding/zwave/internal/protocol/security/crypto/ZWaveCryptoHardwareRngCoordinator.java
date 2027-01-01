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

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.openhab.binding.zwave.internal.protocol.serialmessage.GetRandomMessageClass;

/**
 * Synchronizes the crypto initiation code and the gathering of entropy from the ZWave stick hardware random number
 * generator (if supported)
 *
 * @author Dave Badia
 *
 */
public class ZWaveCryptoHardwareRngCoordinator {
    private final boolean supportsRandom;
    private final CompletableFuture<byte[]> randomBytes = new CompletableFuture<>();

    public ZWaveCryptoHardwareRngCoordinator(boolean supportsRandom) {
        this.supportsRandom = supportsRandom;
    }

    public void analyzeResponse(GetRandomMessageClass controllerGetRandomProcessor) {
        try {
            byte[] bytes = controllerGetRandomProcessor.getRandomBytes();
            if (bytes == null || bytes.length == 0) {
                randomBytes.completeExceptionally(new ZWaveCryptoException("controller GET_RANDOM returned no bytes"));
            } else {
                randomBytes.complete(bytes);
            }
        } catch (ZWaveCryptoException e) {
            randomBytes.completeExceptionally(e);
        }
    }

    public boolean isSupportsRandom() {
        return supportsRandom;
    }

    /**
     * Waits for the controller GetRandom reply. Only call this if {@link #isSupportsRandom()} is true.
     *
     * @throws ZWaveCryptoException if the request failed, timed out or the wait was interrupted
     */
    public byte[] waitForRandom(TimeUnit timeUnit, long timeout) throws ZWaveCryptoException {
        if (!supportsRandom) {
            throw new ZWaveCryptoException("controller doesn't support GetRandom");
        }
        return ZWaveCryptoOperationsFactory.awaitFuture(randomBytes, timeUnit.toSeconds(timeout),
                "controller GetRandom reply");
    }
}
