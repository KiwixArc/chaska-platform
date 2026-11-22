package org.com.platform.chaska.signatureengine.application.internal.outboundservices.tsa;

import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaTimestampResult;

public interface TsaClientPort {

    TsaTimestampResult requestTimestamp(String sha256Hex);

    TsaTimestampResult verifyTsaToken(byte[] tsaTokenBytes, String expectedSha256Hex);

    TsaTimestampResult checkReadiness();
}
