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

package org.openhab.binding.zwave.internal.protocol.security;

import java.security.SecureRandom;

import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoRuntimeException;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;

/**
 * The SPAN table entry for a single peer node. Per 3.6.5.1 there is one SPAN per peer which is shared by both
 * directions and is bound to the key it was established with (Table 7, SPAN table::Security key)
 */
public class ZWaveSpanStorage {
    /**
     * CC:009F.01.00.11.006 The Nonce length MUST be 13 bytes (N = 13 bytes)
     */
    private static final int NONCE_SIZE = 13;

    private ZWaveKeyType keyType;
    private SecureRandom generator;

    public synchronized void establish(ZWaveKeyType keyType, SecureRandom newSpanGenerator) {
        this.keyType = keyType;
        this.generator = newSpanGenerator;
    }

    public synchronized void invalidate() {
        this.keyType = null;
        this.generator = null;
    }

    public synchronized boolean isEstablished() {
        return generator != null;
    }

    public synchronized boolean isEstablishedFor(ZWaveKeyType keyType) {
        return generator != null && this.keyType == keyType;
    }

    public synchronized ZWaveKeyType getKeyType() {
        return keyType;
    }

    public synchronized byte[] getNextIv() {
        if (generator == null) {
            throw new ZWaveCryptoRuntimeException("SPAN has not been established");
        }
        byte[] nonce = new byte[NONCE_SIZE];
        generator.nextBytes(nonce);
        return nonce;
    }
}
