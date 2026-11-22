package org.com.platform.chaska.iam.domain.model.valueobjects;

/**
 * Defines the sensitivity classification level of institutional records and access policies
 * in accordance with ISO 23081 and Zero Trust security principles.
 */
public enum ConfidentialityLevel {
    PUBLIC,
    INTERNAL,
    CONFIDENTIAL,
    RESTRICTED;

    public boolean isAtLeastAsPrivilegedAs(ConfidentialityLevel requiredLevel) {
        return this.ordinal() >= requiredLevel.ordinal();
    }
}
