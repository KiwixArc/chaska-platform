package org.com.platform.chaska.shared;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.com.platform.chaska.iam.infrastructure.pki.reniec.ReniecDniePkiValidationAdapter;
import org.com.platform.chaska.shared.domain.model.valueobjects.SignedIntentEnvelope;
import org.com.platform.chaska.shared.domain.model.valueobjects.SigningIntentPayload;
import org.com.platform.chaska.shared.infrastructure.pki.PkiRevocationValidator;
import org.com.platform.chaska.shared.infrastructure.pki.RevocationEvidence;
import org.com.platform.chaska.shared.infrastructure.pki.RevocationStatus;
import org.com.platform.chaska.shared.infrastructure.security.SigningIntentService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("Shared Security & PKI Hardening Unit Tests")
class SharedSecurityAndPkiHardeningUnitTest {

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    @DisplayName("Sandbox bypass must be disabled by default in ReniecDniePkiValidationAdapter")
    void sandboxBypassDisabledByDefault() {
        ReniecDniePkiValidationAdapter defaultAdapter = new ReniecDniePkiValidationAdapter();
        String nonce = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2";
        String fakePem = "DNIE_CERT_DNI_23837036";
        String fakeSig = "SIGNED_NONCE_" + nonce;

        assertThat(defaultAdapter.verifyChallengeCryptogram(null, fakePem, nonce, fakeSig)).isFalse();
        assertThat(defaultAdapter.extractDniFromCertificate(null, fakePem)).isEmpty();
        assertThat(defaultAdapter.verifyReniecCertificateStatusOcspCrl(null, fakePem)).isFalse();

        // When explicitly enabled for legacy dev sandbox only, simulator strings are accepted
        ReniecDniePkiValidationAdapter enabledAdapter = new ReniecDniePkiValidationAdapter(true);
        assertThat(enabledAdapter.verifyChallengeCryptogram(null, fakePem, nonce, fakeSig)).isTrue();
    }

    @Test
    @DisplayName("SigningIntentService must sign and verify Ed25519 envelopes and reject tampered payloads")
    void signingIntentServiceEd25519SignVerifyAndTamperRejection() {
        SigningIntentService service = new SigningIntentService();
        UUID intentId = UUID.randomUUID();
        UUID slotId = UUID.randomUUID();

        SigningIntentPayload payload = new SigningIntentPayload(
                intentId,
                "SIGN_DOCUMENT_DIGEST",
                slotId,
                "f".repeat(64),
                "Resolucion Directoral 001-2026",
                "APPROVER",
                "23837036",
                Instant.now().plusSeconds(600).toString()
        );

        SignedIntentEnvelope envelope = service.signIntent(payload);
        assertThat(envelope.algorithm()).isEqualTo("Ed25519");
        assertThat(envelope.keyId()).isEqualTo(SigningIntentService.KEY_ID);
        assertThat(envelope.payloadBase64Url()).isNotBlank();
        assertThat(envelope.signatureBase64Url()).isNotBlank();
        assertThat(service.verifyEnvelope(envelope)).isTrue();

        SigningIntentPayload decoded = service.decodePayload(envelope);
        assertThat(decoded.intentId()).isEqualTo(intentId);
        assertThat(decoded.operationType()).isEqualTo("SIGN_DOCUMENT_DIGEST");
        assertThat(decoded.slotId()).isEqualTo(slotId);
        assertThat(decoded.expectedDni()).isEqualTo("23837036");

        // Tamper payload -> Ed25519 verification must fail
        String tamperedPayloadB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"operation\":\"TAMPERED\"}".getBytes(StandardCharsets.UTF_8));
        SignedIntentEnvelope tampered = new SignedIntentEnvelope(
                tamperedPayloadB64,
                envelope.signatureBase64Url(),
                envelope.algorithm(),
                envelope.keyId()
        );
        assertThat(service.verifyEnvelope(tampered)).isFalse();
    }

    @Test
    @DisplayName("SigningIntentService must sign UTF-8 bytes of payloadBase64Url to match KILLAgent v1.0.2 JWS-style contract")
    void signingIntentServiceMatchesKillAgentBase64UrlSignatureContract() throws Exception {
        SigningIntentService service = new SigningIntentService();
        SigningIntentPayload payload = new SigningIntentPayload(
                UUID.randomUUID(),
                "SIGN_AUTH_CHALLENGE",
                null,
                "a".repeat(64),
                "Autenticacion Zero Trust",
                "SIGNER",
                "23837036",
                Instant.now().plusSeconds(300).toString()
        );

        SignedIntentEnvelope envelope = service.signIntent(payload);
        byte[] decodedPub = Base64.getDecoder().decode(service.getPublicKeyBase64());
        var kf = java.security.KeyFactory.getInstance("Ed25519");
        var pubKey = kf.generatePublic(new java.security.spec.X509EncodedKeySpec(decodedPub));
        byte[] sigBytes = Base64.getUrlDecoder().decode(envelope.signatureBase64Url());

        var verifierB64Url = java.security.Signature.getInstance("Ed25519");
        verifierB64Url.initVerify(pubKey);
        verifierB64Url.update(envelope.payloadBase64Url().getBytes(StandardCharsets.UTF_8));
        assertThat(verifierB64Url.verify(sigBytes)).isTrue();

        var verifierRawJson = java.security.Signature.getInstance("Ed25519");
        verifierRawJson.initVerify(pubKey);
        verifierRawJson.update(Base64.getUrlDecoder().decode(envelope.payloadBase64Url()));
        assertThat(verifierRawJson.verify(sigBytes)).isFalse();
    }

    @Test
    @DisplayName("SigningIntentService must load PKCS#8 Ed25519 private keys wrapped in quotes or PEM headers")
    void signingIntentServiceParsesQuotedAndPemWrappedPrivateKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
        KeyPair pair = kpg.generateKeyPair();
        String expectedPubBase64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
        String rawPrivBase64 = Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());

        String quotedKey = "\"" + rawPrivBase64 + "\"";
        String pemKey = "'-----BEGIN PRIVATE KEY-----\\n" + rawPrivBase64 + "\\n-----END PRIVATE KEY-----'";

        SigningIntentService quotedService = new SigningIntentService(quotedKey);
        SigningIntentService pemService = new SigningIntentService(pemKey);

        assertThat(quotedService.getPublicKeyBase64()).isEqualTo(expectedPubBase64);
        assertThat(pemService.getPublicKeyBase64()).isEqualTo(expectedPubBase64);

        SigningIntentPayload payload = new SigningIntentPayload(
                UUID.randomUUID(),
                "SIGN_AUTH_CHALLENGE",
                null,
                "b".repeat(64),
                "Autenticacion Zero Trust",
                "AUTHENTICATION",
                "23837036",
                Instant.now().plusSeconds(180).toString()
        );
        SignedIntentEnvelope envelope = pemService.signIntent(payload);
        assertThat(quotedService.verifyEnvelope(envelope)).isTrue();
    }

    @Test
    @DisplayName("PkiRevocationValidator fail-closed must reject unreachable OCSP/CRL certificates")
    void pkiRevocationValidatorFailClosedBehavior() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        long now = System.currentTimeMillis();
        X500Name dn = new X500Name("CN=CARLOS MENDOZA, SERIALNUMBER=DNI-23837036, C=PE");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                dn, BigInteger.valueOf(now), new Date(now - 60_000L), new Date(now + 86_400_000L), dn, kp.getPublic()
        );
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(kp.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));

        PkiRevocationValidator failOpenValidator = new PkiRevocationValidator(false, 500);
        RevocationEvidence openEvidence = failOpenValidator.validateRevocation(cert, List.of());
        assertThat(openEvidence.status()).isEqualTo(RevocationStatus.UNREACHABLE);
        assertThat(openEvidence.isReachable()).isFalse();

        ReniecDniePkiValidationAdapter failOpenAdapter = new ReniecDniePkiValidationAdapter(false, failOpenValidator);
        assertThat(failOpenAdapter.verifyReniecCertificateStatusOcspCrl(cert, null)).isTrue();

        PkiRevocationValidator failClosedValidator = new PkiRevocationValidator(true, 500);
        assertThat(failClosedValidator.isFailClosed()).isTrue();
        RevocationEvidence closedEvidence = failClosedValidator.validateRevocation(cert, List.of());
        assertThat(closedEvidence.status()).isEqualTo(RevocationStatus.UNREACHABLE);

        ReniecDniePkiValidationAdapter failClosedAdapter = new ReniecDniePkiValidationAdapter(false, failClosedValidator);
        assertThat(failClosedAdapter.verifyReniecCertificateStatusOcspCrl(cert, null)).isFalse();
    }
}
