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
package org.openhab.binding.zwave.handler;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

public class ZWaveControllerHandlerBuildAgeTest {
    private static final Instant NOW = Instant.parse("2026-12-25T18:00:00Z");

    private static String age(Duration duration) {
        return ZWaveControllerHandler.formatBuildAge(NOW.minus(duration), NOW);
    }

    @Test
    public void testFormatBuildAge() {
        assertEquals("(0 minutes ago)", age(Duration.ofSeconds(30)));
        assertEquals("(1 minute ago)", age(Duration.ofSeconds(90)));
        assertEquals("(12 minutes ago)", age(Duration.ofMinutes(12)));
        assertEquals("(59 minutes ago)", age(Duration.ofMinutes(59)));
        assertEquals("(1 hour ago)", age(Duration.ofMinutes(60)));
        assertEquals("(23 hours ago)", age(Duration.ofHours(24).minusSeconds(1)));
        assertEquals("(more than 1 day ago)", age(Duration.ofHours(24)));
        assertEquals("(0 minutes ago)", age(Duration.ofMinutes(-5)));
    }
}
