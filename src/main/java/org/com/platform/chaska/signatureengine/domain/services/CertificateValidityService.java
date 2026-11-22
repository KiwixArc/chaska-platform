package org.com.platform.chaska.signatureengine.domain.services;

import org.com.platform.chaska.signatureengine.domain.model.aggregates.DigitalSignatureRecord;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.CertificateValidityReport;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.DocumentValidityReport;

import java.util.UUID;

public interface CertificateValidityService {

    CertificateValidityReport evaluateCertificatePem(String certificatePemOrBase64);

    CertificateValidityReport evaluateSignatureRecordCertificate(DigitalSignatureRecord record, String optionalCertificatePem);

    DocumentValidityReport evaluateDocumentValidity(UUID documentVersionId);
}
