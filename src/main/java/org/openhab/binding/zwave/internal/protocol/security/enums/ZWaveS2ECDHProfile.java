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

package org.openhab.binding.zwave.internal.protocol.security.enums;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * from CC:009F.01.05.11.010
 * see Table 18, Supported ECDH Profiles
 *
 */
public enum ZWaveS2ECDHProfile implements ZWaveS2BitmaskEnumType {
    /**
     * The public key is 32 bytes, but it's ANS.1 encoded which results in 44 bytes
     */
    Curve25519(0, 32);

    private final int bitPosition;
    private final int publicKeyLengthInBytes;

    private ZWaveS2ECDHProfile(int bitPosition, int publicKeyLengthInBytes) {
        this.bitPosition = bitPosition;
        this.publicKeyLengthInBytes = publicKeyLengthInBytes;
    }

    public int getPublicKeyLengthInBytes() {
        return publicKeyLengthInBytes;
    }

    @Override
    public int getBitPosition() {
        return bitPosition;
    }
}