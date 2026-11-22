package org.com.platform.chaska.users.interfaces.rest.resources;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

@Schema(description = "Payload for updating an institutional collaborator's directory profile attributes.")
public record UpdateUserProfileResource(
        @Schema(description = "Collaborator's updated first names", example = "Carlos Alberto")
        @NotBlank
        String firstNames,

        @Schema(description = "Collaborator's updated last names", example = "Mendoza Quispe")
        @NotBlank
        String lastNames,

        @Schema(description = "Collaborator's updated age", example = "35")
        @NotBlank
        String age,

        @Schema(description = "Collaborator's updated gender", example = "MALE")
        @NotBlank
        String gender,

        @Schema(description = "Collaborator's updated institutional email address", example = "carlos.mendoza@chasca.org.pe")
        @NotBlank
        @Email
        String email
) {
}

