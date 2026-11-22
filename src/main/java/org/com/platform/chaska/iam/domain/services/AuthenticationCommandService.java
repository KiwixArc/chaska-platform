package org.com.platform.chaska.iam.domain.services;

import org.com.platform.chaska.iam.domain.model.commands.IssueAuthenticationChallengeCommand;
import org.com.platform.chaska.iam.domain.model.commands.IssueHardwareReauthChallengeCommand;
import org.com.platform.chaska.iam.domain.model.commands.SignInCommand;
import org.com.platform.chaska.iam.domain.model.commands.VerifyHardwareReauthCommand;
import org.com.platform.chaska.iam.domain.model.entities.AuthenticationChallenge;
import org.com.platform.chaska.iam.domain.model.valueobjects.AuthenticatedSession;
import org.com.platform.chaska.iam.domain.model.valueobjects.HardwareReauthVerification;

import java.util.Optional;

public interface AuthenticationCommandService {

    AuthenticationChallenge handle(IssueAuthenticationChallengeCommand command);

    Optional<AuthenticatedSession> handle(SignInCommand command);

    AuthenticationChallenge handle(IssueHardwareReauthChallengeCommand command);

    HardwareReauthVerification handle(VerifyHardwareReauthCommand command);
}

