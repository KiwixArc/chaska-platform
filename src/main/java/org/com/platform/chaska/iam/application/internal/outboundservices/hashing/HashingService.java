package org.com.platform.chaska.iam.application.internal.outboundservices.hashing;

/**
 * Outbound port for cryptographic password and PIN secret hashing.
 */
public interface HashingService {

    String encode(CharSequence rawPassword);

    boolean matches(CharSequence rawPassword, String encodedPassword);
}
