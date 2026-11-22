package org.com.platform.chaska.signatureengine.application.internal.queryservices.tsa;

import org.com.platform.chaska.signatureengine.application.internal.outboundservices.tsa.TsaClientPort;
import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaStatus;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.TsaTimestampResult;
import org.com.platform.chaska.signatureengine.domain.services.TimeStampingService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class TimeStampingServiceImpl implements TimeStampingService {

    private final TsaClientPort tsaClientPort;
    private final boolean tsaEnabled;
    private final String providerName;
    private final String primaryUrl;

    public TimeStampingServiceImpl(
            TsaClientPort tsaClientPort,
            @Value("${signature.tsa.enabled:true}") boolean tsaEnabled,
            @Value("${signature.tsa.provider-name:FreeTSA.org (RFC 3161)}") String providerName,
            @Value("${signature.tsa.url:https://freetsa.org/tsr}") String primaryUrl
    ) {
        this.tsaClientPort = tsaClientPort;
        this.tsaEnabled = tsaEnabled;
        this.providerName = providerName;
        this.primaryUrl = primaryUrl;
    }

    @Override
    public TsaTimestampResult requestTimestamp(String sha256Hex) {
        return tsaClientPort.requestTimestamp(sha256Hex);
    }

    @Override
    public TsaTimestampResult verifyTsaToken(byte[] tsaTokenBytes, String expectedSha256Hex) {
        return tsaClientPort.verifyTsaToken(tsaTokenBytes, expectedSha256Hex);
    }

    @Override
    public TsaTimestampResult evaluateRecordTimestamp(DigitalSignatureRecord record) {
        if (record == null) {
            return checkTsaReadiness();
        }
        if (Boolean.TRUE.equals(record.getHasTsaTimestamp()) && record.getOfficialTsaTime() != null) {
            return new TsaTimestampResult(
                    TsaStatus.VERIFIED,
                    tsaEnabled,
                    providerName,
                    primaryUrl,
                    record.getOfficialTsaTime(),
                    record.getCertificateSerialNumber(),
                    null,
                    "La firma cuenta con sello de tiempo oficial TSA (RFC 3161) registrado el "
                            + record.getOfficialTsaTime() + "."
            );
        }
        if (Boolean.TRUE.equals(record.getHasTsaTimestamp())) {
            return new TsaTimestampResult(
                    TsaStatus.INVALID,
                    tsaEnabled,
                    providerName,
                    primaryUrl,
                    null,
                    record.getCertificateSerialNumber(),
                    null,
                    "La firma indica sello de tiempo TSA pero carece de fecha oficial registrada."
            );
        }
        if (!tsaEnabled) {
            return new TsaTimestampResult(
                    TsaStatus.DISABLED,
                    false,
                    providerName,
                    primaryUrl,
                    null,
                    record.getCertificateSerialNumber(),
                    null,
                    "El sellado de tiempo TSA (RFC 3161) está deshabilitado en la configuración de este entorno."
            );
        }
        return new TsaTimestampResult(
                TsaStatus.UNAVAILABLE,
                tsaEnabled,
                providerName,
                primaryUrl,
                null,
                record.getCertificateSerialNumber(),
                null,
                "La firma registrada no incluye un sello de tiempo TSA (RFC 3161)."
        );
    }

    @Override
    public TsaTimestampResult checkTsaReadiness() {
        return tsaClientPort.checkReadiness();
    }
}
