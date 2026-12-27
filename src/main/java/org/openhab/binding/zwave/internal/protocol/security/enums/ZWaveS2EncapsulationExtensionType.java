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
 * Defined in 3.6.5.3.3.1 Valid Extensions and Encrypted Extensions
 */
public enum ZWaveS2EncapsulationExtensionType {
    SPAN(0x01, false, true),
    MPAN(0x02, true, true),
    MGRP(0x03, false, true),
    MOS(0x04, false, false);

    private static final Map<Integer, ZWaveS2EncapsulationExtensionType> LOOKUP_TABLE = new ConcurrentHashMap<>();

    private final int bitPosition;
    /**
     * 3.6.5.3.3.1 Valid Extensions and Encrypted Extensions - Table 12
     */
    private final boolean encrypted;
    private final boolean critical;

    private ZWaveS2EncapsulationExtensionType(int bitPosition, boolean encrypted, boolean critical) {
        this.bitPosition = bitPosition;
        this.encrypted = encrypted;
        this.critical = critical;
    }

    public static ZWaveS2EncapsulationExtensionType parse(int data) {
        if (LOOKUP_TABLE.isEmpty()) {
            for (ZWaveS2EncapsulationExtensionType type : ZWaveS2EncapsulationExtensionType.values()) {
                LOOKUP_TABLE.put(type.bitPosition, type);
            }
        }
        return LOOKUP_TABLE.get(data);
    }

    public boolean isEncrypted() {
        return encrypted;
    }

    public byte asByte() {
        return (byte) bitPosition;
    }

    public boolean isCritical() {
        return critical;
    }
}
