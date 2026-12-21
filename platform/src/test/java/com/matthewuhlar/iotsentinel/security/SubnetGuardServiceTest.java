package com.matthewuhlar.iotsentinel.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

class SubnetGuardServiceTest {

    @ParameterizedTest
    @ValueSource(strings = {"192.168.1.0/24", "10.0.10.0/24", "172.16.4.0/22", "192.168.50.0/28"})
    void acceptsValidPrivateSubnets(String cidr) {
        SubnetGuardService guard = new SubnetGuardService(cidr);
        assertEquals(cidr, guard.getAllowedSubnet());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "8.8.8.0/24", "1.1.1.0/24", "10.0.0.0/8", "192.168.0.0/16", "192.168.1.5/24", "127.0.0.0/24"})
    void rejectsPublicBroadOrMalformedSubnets(String cidr) {
        assertThrows(SubnetViolationException.class, () -> new SubnetGuardService(cidr));
    }

    @Test
    void enforcesHostMembershipInsideAllowedSubnet() {
        SubnetGuardService guard = new SubnetGuardService("192.168.1.0/24");

        assertDoesNotThrow(() -> guard.assertIpAllowed("192.168.1.1"));
        assertDoesNotThrow(() -> guard.assertIpAllowed("192.168.1.254"));
        assertDoesNotThrow(() -> guard.assertSubnetAllowed("192.168.1.0/24"));

        assertThrows(SubnetViolationException.class, () -> guard.assertIpAllowed("192.168.1.0"));
        assertThrows(SubnetViolationException.class, () -> guard.assertIpAllowed("192.168.1.255"));
        assertThrows(SubnetViolationException.class, () -> guard.assertIpAllowed("192.168.2.10"));
        assertThrows(SubnetViolationException.class, () -> guard.assertIpAllowed("8.8.8.8"));
        assertThrows(SubnetViolationException.class, () -> guard.assertSubnetAllowed("192.168.2.0/24"));
    }
}
