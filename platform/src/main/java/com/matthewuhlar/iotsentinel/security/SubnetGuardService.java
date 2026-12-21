package com.matthewuhlar.iotsentinel.security;

import com.matthewuhlar.iotsentinel.config.AppSecurityProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/**
 * Platform-side enforcement of the hard subnet scope rule.
 * Both the Python home agent and this Spring Boot platform independently refuse
 * non-RFC 1918 subnets, subnets broader than /22 and any device IP outside the
 * configured ALLOWED_SUBNET.
 */
@Service
public class SubnetGuardService {

    private static final int MIN_PREFIX_LENGTH = 22;
    private static final int MAX_PREFIX_LENGTH = 30;
    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
    );

    private final CidrBlock allowedBlock;

    @Autowired
    public SubnetGuardService(AppSecurityProperties properties) {
        this(properties.getAllowedSubnet());
    }

    public SubnetGuardService(String allowedSubnet) {
        this.allowedBlock = parseAndValidateAllowedSubnet(allowedSubnet);
    }

    public String getAllowedSubnet() {
        return allowedBlock.canonical();
    }

    public void assertSubnetAllowed(String candidateCidr) {
        CidrBlock candidate = parseStrictCidr(candidateCidr);
        if (!allowedBlock.containsNetwork(candidate)) {
            throw new SubnetViolationException(
                    "Refusing scan subnet '" + candidate.canonical()
                            + "': outside platform allowed subnet '" + allowedBlock.canonical() + "'."
            );
        }
    }

    public void assertIpAllowed(String ip) {
        long addr = parseIpv4ToLong(ip);
        if (!allowedBlock.containsHost(addr)) {
            throw new SubnetViolationException(
                    "Refusing device IP '" + ip
                            + "': outside platform allowed subnet '" + allowedBlock.canonical() + "'."
            );
        }
    }

    private static CidrBlock parseAndValidateAllowedSubnet(String cidr) {
        CidrBlock block = parseStrictCidr(cidr);
        if (!isRfc1918Private(block)) {
            throw new SubnetViolationException(
                    "Refusing ALLOWED_SUBNET '" + block.canonical()
                            + "': only RFC 1918 private LAN ranges are permitted."
            );
        }
        if (block.prefixLength < MIN_PREFIX_LENGTH || block.prefixLength > MAX_PREFIX_LENGTH) {
            throw new SubnetViolationException(
                    "Refusing ALLOWED_SUBNET '" + block.canonical()
                            + "': prefix must be between /" + MIN_PREFIX_LENGTH
                            + " and /" + MAX_PREFIX_LENGTH + "."
            );
        }
        return block;
    }

    private static CidrBlock parseStrictCidr(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new SubnetViolationException("Subnet CIDR cannot be blank.");
        }
        String[] parts = raw.trim().split("/");
        if (parts.length != 2) {
            throw new SubnetViolationException("Invalid IPv4 CIDR '" + raw + "'. Expected notation like '192.168.1.0/24'.");
        }
        long ip = parseIpv4ToLong(parts[0]);
        int prefix;
        try {
            prefix = Integer.parseInt(parts[1]);
        } catch (NumberFormatException ex) {
            throw new SubnetViolationException("Invalid CIDR prefix in '" + raw + "'.");
        }
        if (prefix < 0 || prefix > 32) {
            throw new SubnetViolationException("CIDR prefix out of range in '" + raw + "'.");
        }
        long mask = prefix == 0 ? 0L : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
        if ((ip & mask) != ip) {
            throw new SubnetViolationException(
                    "Non-strict CIDR '" + raw + "': host bits must be zero (use network address)."
            );
        }
        long broadcast = ip | (~mask & 0xFFFFFFFFL);
        return new CidrBlock(parts[0].trim(), ip, broadcast, mask, prefix);
    }

    private static long parseIpv4ToLong(String ip) {
        if (ip == null || !IPV4_PATTERN.matcher(ip.trim()).matches()) {
            throw new SubnetViolationException("Invalid IPv4 address: '" + ip + "'.");
        }
        try {
            InetAddress inet = InetAddress.getByName(ip.trim());
            if (!(inet instanceof Inet4Address)) {
                throw new SubnetViolationException("Only IPv4 addresses are supported: '" + ip + "'.");
            }
            byte[] octets = inet.getAddress();
            return ((octets[0] & 0xFFL) << 24)
                    | ((octets[1] & 0xFFL) << 16)
                    | ((octets[2] & 0xFFL) << 8)
                    | (octets[3] & 0xFFL);
        } catch (UnknownHostException ex) {
            throw new SubnetViolationException("Invalid IPv4 address: '" + ip + "'.");
        }
    }

    private static boolean isRfc1918Private(CidrBlock block) {
        CidrBlock net10 = parseStrictCidr("10.0.0.0/8");
        CidrBlock net172 = parseStrictCidr("172.16.0.0/12");
        CidrBlock net192 = parseStrictCidr("192.168.0.0/16");
        return net10.containsNetwork(block)
                || net172.containsNetwork(block)
                || net192.containsNetwork(block);
    }

    private record CidrBlock(String networkText, long network, long broadcast, long mask, int prefixLength) {
        String canonical() {
            return networkText + "/" + prefixLength;
        }

        boolean containsHost(long ip) {
            return ip > network && ip < broadcast && (ip & mask) == network;
        }

        boolean containsNetwork(CidrBlock other) {
            return other.prefixLength >= this.prefixLength
                    && other.network >= this.network
                    && other.broadcast <= this.broadcast;
        }
    }
}
