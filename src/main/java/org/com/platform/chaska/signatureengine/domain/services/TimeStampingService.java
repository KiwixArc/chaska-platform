package org.com.platform.chaska.signatureengine.domain.services;

import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaTimestampResult;

public interface TimeStampingService {

    TsaTimestampResult requestTimestamp(String sha256Hex);

    TsaTimestampResult verifyTsaToken(byte[] tsaTokenBytes, String expectedSha256Hex);

    TsaTimestampResult evaluateRecordTimestamp(DigitalSignatureRecord record);

    TsaTimestampResult checkTsaReadiness();
}
