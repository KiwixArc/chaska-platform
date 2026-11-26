package org.com.platform.chaska.iam.interfaces.rest.transform;

import org.com.platform.chaska.iam.domain.model.commands.IssueAuthenticationChallengeCommand;
import org.com.platform.chaska.iam.domain.model.commands.SignInCommand;
import org.com.platform.chaska.iam.domain.model.commands.VerifyHardwareReauthCommand;
import org.com.platform.chaska.iam.domain.model.entities.AuthenticationChallenge;
import org.com.platform.chaska.iam.domain.model.valueobjects.AuthenticatedSession;
import org.com.platform.chaska.iam.domain.model.valueobjects.HardwareReauthVerification;
import org.com.platform.chaska.iam.interfaces.rest.resources.AuthenticatedSessionResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.AuthenticationChallengeResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.HardwareReauthVerificationResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.IssueChallengeResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.SignInResource;
import org.com.platform.chaska.iam.interfaces.rest.resources.VerifyHardwareReauthResource;
import org.com.platform.chaska.shared.domain.model.valueobjects.SignedIntentEnvelope;

public final class AuthenticationResourceAssembler {

    private AuthenticationResourceAssembler() {
    }

    public static IssueAuthenticationChallengeCommand toCommandFromResource(IssueChallengeResource resource, String clientIpAddress) {
        return new IssueAuthenticationChallengeCommand(
                resource.username(),
                resource.password(),
                clientIpAddress
        );
    }

    public static AuthenticationChallengeResource toResourceFromEntity(AuthenticationChallenge entity) {
        return toResourceFromEntity(entity, null);
    }

    public static AuthenticationChallengeResource toResourceFromEntity(
            AuthenticationChallenge entity,
            SignedIntentEnvelope signingIntent
    ) {
        return new AuthenticationChallengeResource(
                entity.getChallengeId(),
                entity.getUsername(),
                entity.getNonce(),
                entity.getExpiresAt(),
                signingIntent
        );
    }

    public static SignInCommand toCommandFromResource(SignInResource resource, String clientIpAddress) {
        return new SignInCommand(
                resource.nonce(),
                resource.signedNonce(),
                resource.clientCertificatePem(),
                resource.wsConnectionId(),
                clientIpAddress,
                resource.readerName()
        );
    }

    public static AuthenticatedSessionResource toResourceFromValueObject(AuthenticatedSession session) {
        return new AuthenticatedSessionResource(
                session.accountId(),
                session.userId(),
                session.username(),
                session.documentNumber(),
                session.fullName(),
                session.email(),
                session.departmentId(),
                session.businessProfileName(),
                session.activeRoles(),
                session.activePermissions(),
                session.hardwareTokenSessionId(),
                session.wsConnectionId(),
                session.readerName(),
                session.clientIpAddress(),
                session.tokenType(),
                session.accessToken(),
                session.expiresIn(),
                session.lastLogin(),
                session.authenticatedAt()
        );
    }

    public static VerifyHardwareReauthCommand toCommandFromResource(
            VerifyHardwareReauthResource resource,
            String clientIpAddress
    ) {
        return new VerifyHardwareReauthCommand(
                resource.nonce(),
                resource.signedNonce(),
                resource.clientCertificatePem(),
                resource.hardwareTokenSessionId(),
                clientIpAddress
        );
    }

    public static HardwareReauthVerificationResource toResourceFromValueObject(
            HardwareReauthVerification verification
    ) {
        return new HardwareReauthVerificationResource(
                verification.verified(),
                verification.documentNumber(),
                verification.hardwareTokenSessionId(),
                verification.verifiedAt()
        );
    }
}
