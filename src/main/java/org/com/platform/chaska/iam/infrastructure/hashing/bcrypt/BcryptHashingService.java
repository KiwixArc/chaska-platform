package org.com.platform.chaska.iam.infrastructure.hashing.bcrypt;

import org.com.platform.chaska.iam.application.internal.outboundservices.hashing.HashingService;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Marker interface combining the domain HashingService and Spring Security PasswordEncoder.
 */
public interface BcryptHashingService extends HashingService, PasswordEncoder {
}

