package org.com.platform.chaska.shared.infrastructure.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.com.platform.chaska.shared.domain.model.valueobjects.SignedIntentEnvelope;
import org.com.platform.chaska.shared.domain.model.valueobjects.SigningIntentPayload;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Objects;

/**
 * Cryptographic service minting and verifying Ed25519-signed
 * {@link SignedIntentEnvelope}
 * structures for {@code SIGN_DOCUMENT_DIGEST} and {@code SIGN_AUTH_CHALLENGE}
 * hardware operations.
 */
@Slf4j
@Service
public class SigningIntentService {

    public static final String ALGORITHM = "Ed25519";
    public static final String KEY_ID = "chasca-backend-intent-v1";

    private final ObjectMapper objectMapper;
    private final PrivateKey privateKey;
    private final PublicKey publicKey;

    public SigningIntentService() {
        this("");
    }

    @Autowired
    public SigningIntentService(
            @Value("${security.signing-intent.private-key-base64:}") String configuredPrivateKeyBase64) {
        this.objectMapper = new ObjectMapper();
        KeyPair pair = initializeKeyPair(configuredPrivateKeyBase64);
        this.privateKey = pair.getPrivate();
        this.publicKey = pair.getPublic();
    }

    public SignedIntentEnvelope signIntent(SigningIntentPayload payload) {
        Objects.requireNonNull(payload, "SigningIntentPayload must not be null");
        try {
            byte[] payloadJsonBytes = objectMapper.writeValueAsBytes(payload);
            String payloadBase64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(payloadJsonBytes);

            Signature signer = Signature.getInstance(ALGORITHM);
            signer.initSign(privateKey);
            signer.update(payloadBase64Url.getBytes(StandardCharsets.UTF_8));
            byte[] signatureBytes = signer.sign();
            String signatureBase64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(signatureBytes);

            return new SignedIntentEnvelope(
                    payloadBase64Url,
                    signatureBase64Url,
                    ALGORITHM,
                    KEY_ID);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to sign SigningIntentPayload with Ed25519", ex);
        }
    }

    public boolean verifyEnvelope(SignedIntentEnvelope envelope) {
        if (envelope == null
                || envelope.payloadBase64Url() == null || envelope.payloadBase64Url().isBlank()
                || envelope.signatureBase64Url() == null || envelope.signatureBase64Url().isBlank()
                || !ALGORITHM.equals(envelope.algorithm())) {
            return false;
        }
        try {
            Base64.getUrlDecoder().decode(envelope.payloadBase64Url());
            byte[] sigBytes = Base64.getUrlDecoder().decode(envelope.signatureBase64Url());
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(publicKey);
            verifier.update(envelope.payloadBase64Url().getBytes(StandardCharsets.UTF_8));
            return verifier.verify(sigBytes);
        } catch (Exception ex) {
            return false;
        }
    }

    public SigningIntentPayload decodePayload(SignedIntentEnvelope envelope) {
        Objects.requireNonNull(envelope, "SignedIntentEnvelope must not be null");
        try {
            byte[] payloadBytes = Base64.getUrlDecoder().decode(envelope.payloadBase64Url());
            return objectMapper.readValue(new String(payloadBytes, StandardCharsets.UTF_8), SigningIntentPayload.class);
        } catch (Exception ex) {
            throw new IllegalArgumentException("Failed to decode SigningIntentPayload from Base64URL envelope", ex);
        }
    }

    public String getPublicKeyBase64() {
        return Base64.getEncoder().encodeToString(publicKey.getEncoded());
    }

    private KeyPair initializeKeyPair(String configuredPrivateKeyBase64) {
        if (configuredPrivateKeyBase64 != null && !configuredPrivateKeyBase64.isBlank()) {
            try {
                String cleaned = configuredPrivateKeyBase64.trim()
                        .replace("-----BEGIN PRIVATE KEY-----", "")
                        .replace("-----END PRIVATE KEY-----", "")
                        .replaceAll("\\s+", "");
                byte[] pkcs8Bytes = Base64.getDecoder().decode(cleaned);
                KeyFactory kf = KeyFactory.getInstance(ALGORITHM);
                PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8Bytes));

                PrivateKeyInfo privInfo = PrivateKeyInfo.getInstance(pkcs8Bytes);
                Ed25519PrivateKeyParameters bcPriv = (Ed25519PrivateKeyParameters) PrivateKeyFactory
                        .createKey(privInfo);
                Ed25519PublicKeyParameters bcPub = bcPriv.generatePublicKey();
                SubjectPublicKeyInfo pubInfo = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(bcPub);
                PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(pubInfo.getEncoded()));
                log.info("[SigningIntentService] Initialized persistent Ed25519 intent signing key (keyId={})", KEY_ID);
                return new KeyPair(pub, priv);
            } catch (Exception ex) {
                throw new IllegalStateException("Invalid security.signing-intent.private-key-base64 configuration", ex);
            }
        }
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(ALGORITHM);
            KeyPair ephemeral = kpg.generateKeyPair();
            log.info("[SigningIntentService] Generated ephemeral Ed25519 key pair for signing intents (dev/test mode)");
            return ephemeral;
        } catch (Exception ex) {
            throw new IllegalStateException("Ed25519 KeyPairGenerator is unavailable in this JVM", ex);
        }
    }
}
