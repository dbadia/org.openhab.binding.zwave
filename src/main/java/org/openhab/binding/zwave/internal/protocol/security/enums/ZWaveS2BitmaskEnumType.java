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
 * Marker interface that lets the S2 command class generically encode and decode the bitmask fields
 * used throughout the S2 KEX (key exchange) protocol
 * 
 * @author Dave Badia
 *
 */
public interface ZWaveS2BitmaskEnumType {
    // Ideally this wouldn't be public, but we have no choice since this is implemented by enum
    public int getBitPosition();
}
