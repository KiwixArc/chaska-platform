package org.com.platform.chaska.signatureengine.infrastructure.events;

import lombok.extern.slf4j.Slf4j;
import org.com.platform.chaska.shared.domain.model.events.DocumentVersionStoredEvent;
import org.com.platform.chaska.signatureengine.domain.model.commands.DetectSignatureSlotsCommand;
import org.com.platform.chaska.signatureengine.domain.services.SignatureSlotCommandService;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Listens for {@link DocumentVersionStoredEvent} published by DocumentManagement and
 * materializes embedded semantic signature anchor tags ({@code [[SIG:ROLE:DNI]]}) as
 * persisted {@code SignatureSlot} records while avoiding circular bean dependencies.
 */
@Slf4j
@Component
public class DocumentVersionStoredEventListener {

    private final SignatureSlotCommandService signatureSlotCommandService;

    public DocumentVersionStoredEventListener(SignatureSlotCommandService signatureSlotCommandService) {
        this.signatureSlotCommandService = signatureSlotCommandService;
    }

    @EventListener
    public void onDocumentVersionStored(DocumentVersionStoredEvent event) {
        if (event == null || event.versionId() == null || event.detectedSignatureTagsCount() <= 0) {
            return;
        }
        try {
            signatureSlotCommandService.handle(new DetectSignatureSlotsCommand(event.versionId()));
        } catch (Exception ex) {
            log.warn(
                    "[DocumentVersionStoredEventListener] Non-fatal error materializing signature slots for version {}: {}",
                    event.versionId(),
                    ex.getMessage()
            );
        }
    }
}
