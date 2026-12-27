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

/**
 * from CC:009F.01.05.11.015
 *
 */
public enum ZWaveS2KexScheme implements ZWaveS2BitmaskEnumType {
    // @formatter:off
    _1("KEX Scheme 1", 1);
    // @formatter:on

    private final String toStringString;
    private final int bitPosition;

    private ZWaveS2KexScheme(String description, int bitPosition) {
        this.toStringString = description + " " + super.toString();
        this.bitPosition = bitPosition;
    }

    @Override
    public String toString() {
        return toStringString;
    }

    @Override
    public int getBitPosition() {
        return bitPosition;
    }
}